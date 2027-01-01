package com.vento.vpn.platform

import android.content.Context
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.IBinder
import android.util.Log
import java.util.concurrent.atomic.AtomicLong
import com.vento.vpn.MainActivity
import com.vento.vpn.core.diagnostics.DiagnosticsStore
import com.vento.vpn.core.profile.VlessProfileStore
import com.vento.vpn.core.profile.VpnProfileStore
import com.vento.vpn.core.profile.VpnProfile
import com.vento.vpn.core.profile.ProviderAutoGroupTarget
import com.vento.vpn.core.profile.VlessVpnProfile
import com.vento.vpn.core.routing.AppRoutingStore
import com.vento.vpn.core.routing.AppRoutingSettings
import com.vento.vpn.core.routing.AppRoutingMode
import com.vento.vpn.core.protocol.vless.VlessWsHostMode
import com.vento.vpn.platform.VlessConnectivityCheck

/**
 * Android VPN lifecycle. sing-box/libbox owns the packet engine and the TUN
 * descriptor. The old hand-written TCP/DNS packet bridge is no longer started.
 *
 * Manual startup installs the full-route TUN immediately; INTERNET verification
 * is a separate state. AUTO and temporary HTTPS probes require successful real
 * DNS/TCP/TLS/HTTPS through the active VPN before accepting a candidate.
 */
class VentoVpnService : VpnService() {
    @Volatile private var engine: SingBoxEngine? = null
    @Volatile private var starting = false
    private val startGeneration = AtomicLong(0L)
    @Volatile private var destroyed = false
    @Volatile private var userRequestedStop = false
    @Volatile private var stopping = false
    // Main-only. Keep the exact newest manual command until native cleanup finishes.
    private var pendingManualRestart: Intent? = null
    // Main-thread ownership of the exact accepted candidate. A delayed cleanup
    // STOP can only reach this same engine, not a later manual generation.
    private var acceptedAutoRunId: String? = null
    @Volatile private var activeProbeSessionId: String? = null
    private var reconnectAttempts = 0
    // Android start IDs identify delivered service commands. A terminal cleanup
    // must not stop a newer START that Android has already queued. Main-only.
    private var lastCommandStartId = 0
    private val serviceHandler = android.os.Handler(android.os.Looper.getMainLooper())
    private var reconnectRunnable: Runnable? = null
    private val lifecycleLock = Any()

    private fun serviceLiveInstance(): Boolean = !destroyed && !userRequestedStop && !stopping

    override fun onCreate() {
        super.onCreate()
        synchronized(serviceProcessLock) { serviceLive = true; liveService = this }
        QuickTileCommands.lifecycle.changed()
        WidgetCommands.serviceCreated(this)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (startId > 0) lastCommandStartId = startId
        val requestedAction = intent?.action ?: if (
            getSharedPreferences(STATUS_PREFS, MODE_PRIVATE).getBoolean(KEY_DESIRED, false)
        ) ACTION_RECONNECT else null
        if (requestedAction == ACTION_START || requestedAction == ACTION_STOP || requestedAction == ACTION_RECONNECT) {
            DiagnosticsStore(this).add("VPN_ACTION build=${com.vento.vpn.BuildConfig.CI_RUN_NUMBER} action=${requestedAction.substringAfterLast('.')} startId=$startId gen=${startGeneration.get()} stopping=$stopping")
        }
        val autoRunId = intent?.getStringExtra(EXTRA_AUTO_RUN_ID)
        if (intent?.hasExtra(EXTRA_AUTO_RUN_ID) == true &&
            (autoRunId == null || when (requestedAction) {
                ACTION_START -> !autoRuns.mayStart(autoRunId)
                ACTION_STOP -> !autoRuns.mayStop(autoRunId) &&
                    !(acceptedAutoRunId == autoRunId && !userRequestedStop && (starting || engine != null) &&
                        intent?.getBooleanExtra(EXTRA_KEEP_HANDOVER, false) == true)
                else -> true
            })) {
            // A released/revoked/cancelled AUTO cannot mutate a new service
            // generation or stop another user's accepted connection.
            DiagnosticsStore(this).add("VPN_ACTION ignored_stale_auto_command action=${requestedAction?.substringAfterLast('.')}")
            if (engine == null && !starting && !stopping &&
                !getSharedPreferences(STATUS_PREFS, MODE_PRIVATE).getBoolean(KEY_DESIRED, false))
                stopOwnedServiceCommand()
            return if (engine != null || starting || stopping) START_STICKY else START_NOT_STICKY
        }
        when (requestedAction) {
            ACTION_STOP -> {
                // User OFF is always allowed. An internally requested active
                // handover is refused before any generation/engine teardown if
                // the OS is not actually blocking non-VPN traffic.
                if (intent?.getBooleanExtra(EXTRA_PROTECTED_TRANSITION, false) == true &&
                    (engine != null || starting || stopping) &&
                    TransitionProtection.enabled(this) && !systemLockdownConfirmed()) {
                    publishTransitionRefused()
                    return START_STICKY
                }
                // A late verification from the old engine can complete between UI dispatch
                // and this command. Re-establish the marker before invalidating that generation.
                TransitionProtection.ensureManualHandover(this, intent?.getBooleanExtra(EXTRA_PROTECTED_TRANSITION, false) == true)
                val stopProbeSessionId = intent?.getStringExtra(EXTRA_PROBE_SESSION_ID)
                // A real user OFF ends a handover; internal stops keep the marker
                // across DISCONNECTED, native probe failures and next candidate.
                if (stopProbeSessionId == null && intent?.getBooleanExtra(EXTRA_PROTECTED_TRANSITION, false) != true &&
                    intent?.getBooleanExtra(EXTRA_KEEP_HANDOVER, false) != true) TransitionProtection.endHandover(this)
                if (stopProbeSessionId != null && stopProbeSessionId != activeProbeSessionId) {
                    DiagnosticsStore(this).add("VPN: отклонена остановка устаревшей probe-сессии")
                    return START_NOT_STICKY
                }
                // The notification, widget, or other explicit external STOP
                // revokes the process worker even while no candidate TUN exists.
                if (autoRunId == null && stopProbeSessionId == null) autoRuns.revoke()
                if (stopProbeSessionId == null) acceptedAutoRunId = null
                LanSharing.stop("VPN меняется · раздача выключена")
                if (stopProbeSessionId == null) {
                    val prefs = getSharedPreferences(STATUS_PREFS, MODE_PRIVATE)
                    val editor = prefs.edit().putLong(KEY_MANUAL_COMMAND_GENERATION,
                        prefs.getLong(KEY_MANUAL_COMMAND_GENERATION, 0L) + 1L)
                    if (activeProbeSessionId != null) editor.putString(KEY_PROBE_CANCELLED_SESSION_ID, activeProbeSessionId)
                    editor.apply()
                }
                if (stopProbeSessionId == null || stopProbeSessionId == activeProbeSessionId) {
                    activeProbeSessionId = null
                }
                userRequestedStop = true
                pendingManualRestart = null
                // Invalidate any in-flight connect attempt immediately, before native shutdown starts.
                // This prevents a late startup exception from overwriting the user's OFF request.
                startGeneration.incrementAndGet()
                starting = false
                getSharedPreferences(STATUS_PREFS, MODE_PRIVATE).edit().putBoolean(KEY_DESIRED, false).apply()
                cancelReconnect()
                if (!stopping) {
                    stopping = true
                    publishStatus(STATUS_STOPPING, "Отключение VPN…")
                    // sing-box shutdown can block while native sockets and TUN are released.
                    // Never do that work on Android's service main thread.
                    Thread({
                        stopEngine()
                        serviceHandler.post { finishUnexpectedCleanup(wasProbe = false, revoked = false) }
                    }, "Vento-vpn-stop").start()
                }
                return START_NOT_STICKY
            }
            ACTION_START, ACTION_RECONNECT -> {
                // A background reconnect cannot revive an explicit OFF or
                // overwrite the pending manual command during shutdown.
                if (requestedAction == ACTION_RECONNECT && (stopping || userRequestedStop || autoRuns.hasAuthority()))
                    return START_NOT_STICKY
                // If a guarded STOP was rejected, the queued START must also
                // preserve the live engine and republish its actual state.
                if (requestedAction == ACTION_START &&
                    intent?.getBooleanExtra(EXTRA_PROTECTED_TRANSITION, false) == true &&
                    engine != null && !stopping &&
                    TransitionProtection.enabled(this) && !systemLockdownConfirmed()) {
                    publishTransitionRefused()
                    return START_STICKY
                }
                val requestedProbeSessionId = intent?.getStringExtra(EXTRA_PROBE_SESSION_ID)
                val routePrefs = getSharedPreferences(STATUS_PREFS, MODE_PRIVATE)
                // A duplicate START while this manual session is running has no right to
                // rewrite the next reconnect target or verification mode. A real switch
                // still uses the guarded STOP/START path, including a queued restart.
                if (requestedAction == ACTION_START && requestedProbeSessionId == null &&
                    activeProbeSessionId == null && !stopping && (starting || engine != null)) {
                    DiagnosticsStore(this).add("VPN_ACTION ignored_duplicate_start")
                    return START_STICKY
                }
                if (requestedAction == ACTION_START && requestedProbeSessionId == null && autoRunId == null) {
                    autoRuns.revoke()
                    acceptedAutoRunId = null
                    TransitionProtection.endHandover(this, TransitionProtection.AUTO)
                }
                if (requestedAction == ACTION_START && (engine == null || stopping))
                    TransitionProtection.ensureManualHandover(this, intent?.getBooleanExtra(EXTRA_PROTECTED_TRANSITION, false) == true)
                if (requestedAction == ACTION_RECONNECT &&
                    !routePrefs.getBoolean(KEY_DESIRED, false)) {
                    if (engine == null && !starting && !stopping) stopOwnedServiceCommand()
                    return START_NOT_STICKY
                }
                // Restore the accepted pair, never the currently browsed profile/source.
                // For an upgrade from an older app, an actual recorded active pair is
                // the only allowed fallback. No active ID means a fresh manual START.
                val reconnect = requestedAction == ACTION_RECONNECT
                val pinnedId = routePrefs.getString(KEY_DESIRED_PROFILE_ID, null)
                val expectedProfileId = if (reconnect) {
                    pinnedId ?: routePrefs.getString(KEY_ACTIVE_PROFILE_ID, null)
                } else intent?.getStringExtra(EXTRA_EXPECTED_PROFILE_ID)
                val reconnectSourcePref = if (pinnedId != null) KEY_DESIRED_SOURCE_KEY else KEY_ACTIVE_SOURCE_KEY
                val reconnectPairHasSource = routePrefs.contains(reconnectSourcePref)
                // Empty string means explicitly unscoped, not "read the last UI subscription".
                val sourceKey = when {
                    reconnect -> routePrefs.getString(reconnectSourcePref, "").orEmpty()
                    intent?.hasExtra(EXTRA_POLICY_SOURCE_KEY) == true ->
                        intent.getStringExtra(EXTRA_POLICY_SOURCE_KEY).orEmpty()
                    requestedProbeSessionId != null -> ""
                    else -> com.vento.vpn.core.profile.XrayRuntimePolicyStore(this).selectedSourceKey().orEmpty()
                }
                // The selected logical AUTO row has its own identity, apart
                // from the candidate leaf. A reconnect keeps the accepted row
                // only while that same source still publishes the declaration.
                val groupTag = if (reconnect && pinnedId != null)
                    routePrefs.getString(KEY_DESIRED_GROUP_TAG, null)
                    else if (!reconnect) intent?.getStringExtra(EXTRA_PROVIDER_GROUP_TAG) else null
                val groupFingerprint = if (reconnect && pinnedId != null)
                    routePrefs.getString(KEY_DESIRED_GROUP_FINGERPRINT, null)
                    else if (!reconnect) intent?.getStringExtra(EXTRA_PROVIDER_GROUP_FINGERPRINT) else null
                val groupTarget = if (groupTag != null && groupFingerprint != null)
                    ProviderAutoGroupTarget(groupTag, groupFingerprint) else null
                val groupTokenComplete = (groupTag == null) == (groupFingerprint == null)
                // Preserve the exact logical selector across permission, queued
                // restart and reconnection. AUTO/probe commands have separate leases.
                val isManualStart = !reconnect && autoRunId == null && requestedProbeSessionId == null
                val manualBinding = when {
                    reconnect -> routePrefs.getString(if (pinnedId != null) KEY_DESIRED_MANUAL_SELECTOR else KEY_ACTIVE_MANUAL_SELECTOR, null)
                    isManualStart && intent?.hasExtra(EXTRA_MANUAL_SELECTOR) == true ->
                        intent.getStringExtra(EXTRA_MANUAL_SELECTOR).orEmpty().ifBlank { null }
                    isManualStart -> VpnProfileStore(this).currentManualBinding()
                    autoRunId != null && requestedProbeSessionId == null ->
                        intent?.getStringExtra(EXTRA_MANUAL_SELECTOR).orEmpty().ifBlank { null }
                    else -> null
                }
                if (requestedAction == ACTION_START && requestedProbeSessionId == null) {
                    val prefs = getSharedPreferences(STATUS_PREFS, MODE_PRIVATE)
                    prefs.edit().putLong(KEY_MANUAL_COMMAND_GENERATION,
                        prefs.getLong(KEY_MANUAL_COMMAND_GENERATION, 0L) + 1L)
                        .putBoolean(KEY_REQUIRE_VERIFIED, intent?.getBooleanExtra(EXTRA_REQUIRE_VERIFIED, false) == true)
                        .putString(KEY_DESIRED_SOURCE_KEY, sourceKey)
                        .remove(KEY_DESIRED_PROFILE_ID).remove(KEY_DESIRED_GROUP_TAG)
                        .remove(KEY_DESIRED_GROUP_FINGERPRINT).remove(KEY_DESIRED_MANUAL_SELECTOR).apply()
                }
                if (requestedAction == ACTION_START && requestedProbeSessionId != null) {
                    val requestedGeneration = intent?.getLongExtra(EXTRA_PROBE_COMMAND_GENERATION, -1L) ?: -1L
                    val currentGeneration = getSharedPreferences(STATUS_PREFS, MODE_PRIVATE)
                        .getLong(KEY_MANUAL_COMMAND_GENERATION, 0L)
                    if (requestedGeneration != currentGeneration) return START_NOT_STICKY
                }
                if (requestedAction == ACTION_START && requestedProbeSessionId == null && activeProbeSessionId != null) {
                    // A real user connect takes ownership from a temporary HTTPS probe.
                    // Invalidate its generation, release its TUN, then restart as a manual session.
                    userRequestedStop = false
                    reconnectAttempts = 0
                    getSharedPreferences(STATUS_PREFS, MODE_PRIVATE).edit().putBoolean(KEY_DESIRED, true).apply()
                    cancelReconnect()
                    getSharedPreferences(STATUS_PREFS, MODE_PRIVATE).edit()
                        .putString(KEY_PROBE_CANCELLED_SESSION_ID, activeProbeSessionId).apply()
                    startGeneration.incrementAndGet()
                    starting = false
                    pendingManualRestart = retainManualStart(intent, sourceKey, manualBinding)
                    if (!stopping) {
                        stopping = true
                        publishStatus(STATUS_STOPPING, "Переключение с проверки на ручное подключение…")
                        Thread({
                            stopEngine()
                            serviceHandler.post { finishUnexpectedCleanup(wasProbe = true, revoked = false) }
                        }, "Vento-probe-manual-takeover").start()
                    }
                    return START_STICKY
                }
                if (requestedAction == ACTION_START) {
                    if (requestedProbeSessionId != null) {
                        if (activeProbeSessionId != null && activeProbeSessionId != requestedProbeSessionId) {
                            return START_NOT_STICKY
                        }
                        val currentState = getSharedPreferences(STATUS_PREFS, MODE_PRIVATE)
                            .getString(KEY_STATE, STATUS_DISCONNECTED)
                        if (stopping || starting || engine != null ||
                            currentState !in setOf(STATUS_DISCONNECTED, STATUS_FAILED)) {
                            return START_NOT_STICKY
                        }
                        activeProbeSessionId = requestedProbeSessionId
                    }
                    userRequestedStop = false
                    reconnectAttempts = 0
                    getSharedPreferences(STATUS_PREFS, MODE_PRIVATE).edit()
                        .putBoolean(KEY_DESIRED, requestedProbeSessionId == null).apply()
                }
                if (stopping) {
                    // Preserve a fast OFF→ON tap without starting a second libbox/TUN instance.
                    if (requestedAction == ACTION_START && requestedProbeSessionId == null)
                        pendingManualRestart = retainManualStart(intent, sourceKey, manualBinding)
                    return START_STICKY
                }
                if (userRequestedStop || starting || engine != null) return START_STICKY
                cancelReconnect()
                acceptedAutoRunId = autoRunId
                starting = true
                val requireVerified = requestedProbeSessionId != null ||
                    getSharedPreferences(STATUS_PREFS, MODE_PRIVATE).getBoolean(KEY_REQUIRE_VERIFIED, false)
                val requestGeneration = startGeneration.incrementAndGet()
                val acceptedAt = android.os.SystemClock.elapsedRealtime()
                val requestAt = intent?.getLongExtra(EXTRA_START_REQUEST_ELAPSED, -1L) ?: -1L
                val dispatchMillis = if (requestAt in 0L..acceptedAt) acceptedAt - requestAt else -1L
                publishStatus(STATUS_CONNECTING, "Запуск VPN…")
                startForeground(NOTIFICATION_ID, buildNotification("Запуск VPN…"))
                Thread({
                    val diagnostics = DiagnosticsStore(this)
                    var groupPublication: ProviderAutoGroupPublication? = null
                    // Handler-owned publication marker. A successful current TUN
                    // is not disconnected merely because a later refresh retires browsing selection.
                    var manualPublished = false
                    fun manualSelectionCurrent(profileId: String): Boolean {
                        val store = VpnProfileStore(this)
                        if (manualBinding != null) return groupTarget == null &&
                            store.validatesManualBinding(manualBinding, profileId, sourceKey, requireSelected = isManualStart)
                        return !isManualStart || store.currentManualBinding() == null
                    }
                    fun currentSourceContains(profileId: String): Boolean {
                        if ((!reconnect && autoRunId == null) || sourceKey.isBlank()) return true
                        val subscriptions = getSharedPreferences("vento_subscriptions", MODE_PRIVATE)
                        return subscriptions.getStringSet("urls", emptySet()).orEmpty()
                            .any { SubscriptionKey.stable(it) == sourceKey } &&
                            profileId in subscriptions.getStringSet("profiles_$sourceKey", emptySet()).orEmpty()
                    }
                    fun timing(stage: String) {
                        diagnostics.add("CONNECT_TIMING stage=$stage ms=${android.os.SystemClock.elapsedRealtime() - acceptedAt}")
                    }
                    // Publish startup state on the same thread that processes STOP/START.
                    // A late background proof cannot overwrite a user's OFF command.
                    fun reportActive(candidate: SingBoxEngine, state: String, message: String, profile: VpnProfile) {
                        val publication = groupPublication
                        serviceHandler.post {
                            if (!isCurrentStart(requestGeneration) || engine !== candidate || destroyed || userRequestedStop) return@post
                            if (candidate.hasUpstreamProtectionFailure()) {
                                handleUnexpectedEngineStop(requestGeneration, candidate, protectionFailed = true)
                                return@post
                            }
                            if (groupTarget != null || autoRunId != null || reconnect || manualBinding != null || isManualStart) {
                                // A handler callback carries the exact worker-prepared
                                // source snapshot, not mutable selection or decoded catalog.
                                // Serialize source validation and status publication with
                                // provider refresh; do not authorize a changed logical row.
                                val published = synchronized(SubscriptionMutationLock.lock) {
                                    if ((groupTarget != null && publication?.matchesCurrent(this) != true) ||
                                        (!manualPublished && (!currentSourceContains(profile.identity) ||
                                            !manualSelectionCurrent(profile.identity)))) false
                                    else {
                                        publishStatus(state, message, profile, sourceKey, groupTarget, manualBinding)
                                        if (manualBinding != null || isManualStart) manualPublished = true
                                        true
                                    }
                                }
                                if (!published) {
                                    handleStartupFailure(requestGeneration, if (groupTarget != null)
                                        "Группа AUTO изменилась. Выберите её заново."
                                    else "Сервер больше не принадлежит исходной подписке. Выберите сервер.")
                                    return@post
                                }
                            } else publishStatus(state, message, profile, sourceKey)
                            runCatching { updateNotification(if (state == STATUS_CONNECTED) "VPN подключён · HTTPS проверен" else message) }
                            if (state == STATUS_CONNECTED) timing("connected")
                            // The start flag belongs to the service command thread.
                            // An older worker must not clear a newer generation's flag.
                            starting = false
                        }
                    }
                    fun tunnelStarted(candidate: SingBoxEngine, profile: VpnProfile) {
                        candidate.assertUpstreamSocketsProtected()
                        timing("tun_started")
                        if (!requireVerified) reportActive(candidate, STATUS_TUN_READY,
                            "Туннель активен · проверяю HTTPS…", profile)
                    }
                    fun checkRoute(candidate: SingBoxEngine, routing: AppRoutingSettings): FullRouteConnectivityCheck.Result {
                        val cancelled = { !isCurrentStart(requestGeneration) }
                        fun unavailable(stage: String, reason: String) = FullRouteConnectivityCheck.Result(
                            false, false, false, null, 0, stage, reason)
                        if (probeAppExcluded(routing.mode, routing.packages, packageName)) {
                            return unavailable("APP_EXCLUDED", "Vento исключён правилами маршрутизации")
                        }
                        if (!AndroidDefaultNetworkMonitor.awaitPublishedInterface(10_000L, cancelled)) {
                            return unavailable("PHYSICAL_INTERFACE", "Физический интерфейс не подтверждён")
                        }
                        timing("interface_published")
                        val vpn = candidate.awaitVpnProbeNetwork(cancelled)
                            ?: return unavailable("VPN_NETWORK", "Android не подтвердил сеть текущего TUN для проверки")
                        val transport = candidate.capturePinnedVpnTransport(vpn) { !cancelled() }
                            ?: return unavailable("VPN_SOURCE_DNS", "Нет безопасного исходного адреса и DNS текущего TUN")
                        timing("probe_network_bound")
                        return FullRouteConnectivityCheck.run(
                            dnsStrategy = candidate.fullRouteDnsStrategy(),
                            resolve = { host -> transport.resolve(host).toTypedArray() },
                            openSocket = { transport.socketFactory.createSocket() },
                            cancelled = { cancelled() || !transport.isCurrent() }
                        )
                    }
                    fun reportVerification(candidate: SingBoxEngine, profile: VpnProfile, proof: FullRouteConnectivityCheck.Result) {
                        if (proof.passed) reportActive(candidate, STATUS_CONNECTED, "VPN подключён · HTTPS проверен", profile)
                        else reportActive(candidate, STATUS_TUN_READY,
                            if (proof.failedStage == "APP_EXCLUDED") "Туннель активен · Vento исключён, HTTPS не проверен"
                            else "Туннель активен · доступ в интернет не подтверждён", profile)
                    }
                    diagnostics.add("CONNECT_TIMING stage=service_accepted dispatch_ms=$dispatchMillis")
                    try {
                        if (!isCurrentStart(requestGeneration)) return@Thread
                        // Release the headless probe's process-global command.sock before production VPN startup.
                        VentoProbeSession.stop()
                        timing("probe_released")
                        val profileStore = VpnProfileStore(this)
                        // selected() already performs the required schema migration under the store lock.
                        val selectedProfile = if (requestedProbeSessionId != null && expectedProfileId != null) {
                            profileStore.profiles().firstOrNull { it.identity == expectedProfileId }
                                ?: error("Сервер для проверки больше недоступен")
                        } else if (reconnect || autoRunId != null) {
                            check(!expectedProfileId.isNullOrBlank() &&
                                (if (reconnect) reconnectPairHasSource else intent?.hasExtra(EXTRA_POLICY_SOURCE_KEY) == true)) {
                                "Сервер для переподключения или AUTO не подтверждён. Выберите сервер."
                            }
                            profileStore.profiles().firstOrNull { it.identity == expectedProfileId }
                                ?: throw IllegalStateException("Сервер для переподключения или AUTO больше недоступен. Выберите сервер.")
                        } else {
                            val selected = profileStore.selected()
                                ?: throw IllegalStateException("Не выбран профиль VPN")
                            check(expectedProfileId == null || selected.identity == expectedProfileId) {
                                "Выбранный сервер изменился до запуска."
                            }
                            selected
                        }
                        timing("profile_loaded")
                        fun requireCurrentGroup() {
                            check(synchronized(SubscriptionMutationLock.lock) { manualSelectionCurrent(selectedProfile.identity) }) {
                                "Группа изменилась. Выберите сервер заново."
                            }
                            check(groupTokenComplete && (groupTarget == null || requestedProbeSessionId == null)) {
                                "Группа AUTO изменилась. Выберите её заново."
                            }
                            check(synchronized(SubscriptionMutationLock.lock) { currentSourceContains(selectedProfile.identity) }) {
                                if (autoRunId != null) diagnostics.add("VPN_ACTION auto_source_membership_missing")
                                "Сервер больше не принадлежит исходной подписке. Выберите сервер."
                            }
                            if (groupTarget != null) {
                                // First check decodes once; subsequent checks compare
                                // the exact serialized publication without rebuilding it.
                                if (groupPublication == null) groupPublication = ProviderAutoGroupPublication.capture(
                                    this, sourceKey, groupTarget, selectedProfile.identity)
                                check(groupPublication?.matchesCurrent(this) == true) {
                                    "Группа AUTO изменилась. Выберите её заново."
                                }
                            }
                        }
                        val runtimePolicy = synchronized(SubscriptionMutationLock.lock) {
                            requireCurrentGroup()
                            com.vento.vpn.core.profile.XrayRuntimePolicyStore(this)
                                .forProfile(selectedProfile, sourceKey.ifBlank { null })
                        }
                        if (!runtimePolicy.isNullOrBlank()) {
                            val warnings = runCatching {
                                val array = org.json.JSONObject(runtimePolicy).optJSONArray("warnings")
                                (0 until (array?.length() ?: 0)).map { array!!.optString(it) }.filter(String::isNotBlank)
                            }.getOrDefault(emptyList())
                            if (warnings.isNotEmpty()) {
                                DiagnosticsStore(this).add("Xray policy: часть параметров требует отдельной реализации: ${warnings.joinToString("; ")}")
                            }
                        }

                        // Do not create the libbox command server or start a VLESS
                        // probe until Android exposes a real physical upstream.
                        val upstream = AndroidDefaultNetworkMonitor.awaitPhysicalInterface(this, cancelled = { !isCurrentStart(requestGeneration) })
                            ?: throw IllegalStateException(
                                "Нет готовой физической сети Wi-Fi/мобильной связи: интерфейс, индекс или LinkProperties недоступны"
                            )
                        DiagnosticsStore(this).add(
                            "Физическая сеть до sing-box: ${upstream.diagnostic()}"
                        )

                        timing("physical_network_ready")
                        requireCurrentGroup()
                        if (selectedProfile !is VlessVpnProfile) {
                            // Start the final TUN directly. The old flow launched a DNS-only
                            // probe engine, ran DNS/TCP/TLS/HTTPS, stopped it, and then launched
                            // a second full-route engine. FullRouteConnectivityCheck below is
                            // the authoritative end-to-end verification, so the extra engine
                            // lifecycle only added latency without increasing final confidence.
                            val appRouting = AppRoutingStore(this).load().requireValid()
                            diagnostics.add(
                                "${selectedProfile.protocol}: ${selectedProfile.server}:${selectedProfile.port}; запускаю полный TUN без промежуточного probe"
                            )
                            lateinit var fullEngine: SingBoxEngine
                            fullEngine = SingBoxEngine(this,
                                onProtectionFailed = { runOnUiThread {
                                    handleUnexpectedEngineStop(requestGeneration, fullEngine, protectionFailed = true)
                                } }) {
                                runOnUiThread { handleUnexpectedEngineStop(requestGeneration, fullEngine) }
                            }
                            synchronized(lifecycleLock) {
                                if (!isCurrentStart(requestGeneration)) return@Thread
                                engine = fullEngine
                                fullEngine.startProfile(selectedProfile, fullRoute = true, appRouting = appRouting, runtimePolicy = runtimePolicy)
                            }
                            if (!isCurrentStart(requestGeneration)) return@Thread
                            tunnelStarted(fullEngine, selectedProfile)
                            val fullProbe = checkRoute(fullEngine, appRouting)
                            timing(if (fullProbe.passed) "https_verified" else "https_failed")
                            fullEngine.assertUpstreamSocketsProtected()
                            if (!isCurrentStart(requestGeneration)) return@Thread // stop worker owns cleanup
                            diagnostics.add(
                                "${selectedProfile.protocol} полный TUN: DNS=${fullProbe.dnsPassed}, TCP=${fullProbe.tcpPassed}, TLS=${fullProbe.tlsPassed}, HTTPS=${fullProbe.httpStatus ?: "нет ответа"}"
                            )
                            if (!acceptStartedTun(requireVerified, fullProbe.passed)) {
                                serviceHandler.post {
                                    handleStartupFailure(requestGeneration,
                                        "Ошибка: ${selectedProfile.protocol} не передаёт трафик через TUN")
                                }
                            } else {
                                diagnostics.add("${selectedProfile.protocol}: проверка TUN passed=${fullProbe.passed} stage=${fullProbe.failedStage}")
                                reportVerification(fullEngine, selectedProfile, fullProbe)
                            }
                            return@Thread
                        }
                        val profile = selectedProfile.value
                        val appRouting = AppRoutingStore(this).load().requireValid()
                        DiagnosticsStore(this).add("Маршрутизация приложений: режим=" + appRouting.mode + ", выбрано=" + appRouting.packages.size)
                        DiagnosticsStore(this).add(
                            "VLESS-профиль: ${profile.server}:${profile.port}, transport=${profile.network}, " +
                                "security=${profile.security}, flow=${profile.flow ?: "none"}, " +
                                "sni=${profile.serverName ?: "не задан"}, hostHeader=${if (profile.hostHeader.isNullOrBlank()) "нет" else "есть"}, " +
                                "path=${if (profile.path.isNullOrBlank()) "нет" else "есть"}, " +
                                "alpn=${profile.alpn.joinToString(",").ifBlank { "default" }}, fp=${profile.fingerprint ?: "default"}"
                        )
                        // One full-route libbox lifecycle replaces the old DNS-only probe
                        // lifecycle followed by a second full-route start. Manual TUN_READY
                        // is distinct from verified CONNECTED; only strict attempts reject a failed proof.
                        val wsHostModes = if (profile.network == "ws" && profile.hostHeader.isNullOrBlank()) {
                            listOf(VlessWsHostMode.OMIT, VlessWsHostMode.SNI_FALLBACK)
                        } else {
                            listOf(VlessWsHostMode.PROFILE)
                        }
                        var selectedWsHostMode = VlessWsHostMode.PROFILE
                        var acceptedEngine: SingBoxEngine? = null
                        var acceptedProbe: FullRouteConnectivityCheck.Result? = null
                        for (mode in wsHostModes) {
                            if (!isCurrentStart(requestGeneration)) return@Thread
                            requireCurrentGroup()
                            val modeLabel = when (mode) {
                                VlessWsHostMode.OMIT -> "A: без HTTP Host"
                                VlessWsHostMode.SNI_FALLBACK -> "B: Host из TLS SNI"
                                VlessWsHostMode.PROFILE -> "профильный Host"
                            }
                            lateinit var candidateEngine: SingBoxEngine
                            candidateEngine = SingBoxEngine(this,
                                onProtectionFailed = { runOnUiThread {
                                    handleUnexpectedEngineStop(requestGeneration, candidateEngine, protectionFailed = true)
                                } }) {
                                runOnUiThread { handleUnexpectedEngineStop(requestGeneration, candidateEngine) }
                            }
                            try {
                                diagnostics.add("VLESS: запуск полного TUN, режим $modeLabel")
                                synchronized(lifecycleLock) {
                                    if (!isCurrentStart(requestGeneration)) return@Thread
                                    engine = candidateEngine
                                    candidateEngine.start(
                                        profile,
                                        fullRoute = true,
                                        appRouting = appRouting,
                                        wsHostMode = mode,
                                        runtimePolicy = runtimePolicy
                                    )
                                }
                                if (!isCurrentStart(requestGeneration)) return@Thread // stop worker owns cleanup
                                tunnelStarted(candidateEngine, selectedProfile)
                                val fullProbe = checkRoute(candidateEngine, appRouting)
                                timing(if (fullProbe.passed) "https_verified" else "https_failed")
                                candidateEngine.assertUpstreamSocketsProtected()
                                if (!isCurrentStart(requestGeneration)) return@Thread // stop worker owns cleanup
                                diagnostics.add(
                                    "VLESS полный TUN ($modeLabel): DNS=${fullProbe.dnsPassed}, TCP=${fullProbe.tcpPassed}, " +
                                        "TLS=${fullProbe.tlsPassed}, HTTPS=${fullProbe.httpStatus ?: "нет ответа"}, bytes=${fullProbe.responseBytes}"
                                )
                                if (acceptStartedTun(requireVerified, fullProbe.passed)) {
                                    selectedWsHostMode = mode
                                    acceptedEngine = candidateEngine
                                    acceptedProbe = fullProbe
                                    diagnostics.add("VLESS: TUN остаётся активным; HTTPS=${fullProbe.passed}; повторный запуск ядра не нужен")
                                    break
                                }
                                if (fullProbe.error != null) {
                                    diagnostics.add("VLESS проверка: этап ${fullProbe.failedStage ?: "неизвестен"}; ${fullProbe.error}")
                                }
                            } catch (error: Exception) {
                                // A failed protection callback is not a reachability/fallback case.
                                if (candidateEngine.hasUpstreamProtectionFailure()) throw error
                                diagnostics.add("VLESS режим $modeLabel не прошёл: ${error.javaClass.simpleName}: ${error.message ?: "без описания"}")
                            }
                            if (acceptedEngine !== candidateEngine) {
                                // Serialize disposal with STOP/START. A cancelled worker
                                // must never close the new engine's network monitor.
                                synchronized(lifecycleLock) {
                                    if (!isCurrentStart(requestGeneration)) return@Thread
                                    if (engine === candidateEngine) {
                                        engine = null
                                        runCatching { candidateEngine.stop() }
                                    }
                                }
                            }
                        }
                        val activeEngine = acceptedEngine
                            ?: throw IllegalStateException("VLESS не прошёл проверку полного TUN и HTTPS")
                        val verifiedProbe = acceptedProbe
                            ?: throw IllegalStateException("Нет результата проверки полного TUN")
                        if (!isCurrentStart(requestGeneration)) return@Thread // stop worker owns cleanup
                        diagnostics.add("VLESS: выбран режим $selectedWsHostMode; HTTPS=${verifiedProbe.passed} stage=${verifiedProbe.failedStage}")
                        // Report the accepted TUN before optional traffic-counter diagnostics.
                        reportVerification(activeEngine, selectedProfile, verifiedProbe)
                        val tunCounters = runCatching { TunTrafficStats.read() }.getOrNull()
                        if (tunCounters != null) {
                            diagnostics.add(
                                "Счётчики доступны (${tunCounters.sourceDescription}): ${tunCounters.interfaceName}, " +
                                    "RX=${tunCounters.receivedBytes}, TX=${tunCounters.transmittedBytes}"
                            )
                        }
                    } catch (error: Exception) {
                        if (!isCurrentStart(requestGeneration)) {
                            DiagnosticsStore(this).add("VPN: подключение отменено пользователем; поздняя ошибка запуска проигнорирована")
                            return@Thread
                        }
                        Log.e(TAG, "sing-box startup failed", error)
                        DiagnosticsStore(this).add(
                            "sing-box: ошибка запуска ${error.javaClass.simpleName}: ${error.message ?: "без описания"}"
                        )
                        serviceHandler.post {
                            handleStartupFailure(requestGeneration,
                                "Ошибка запуска VPN: ${error.message ?: error.javaClass.simpleName}")
                        }
                    }
                }, "Vento-sing-box-start").start()
            }
            else -> return START_NOT_STICKY
        }
        return START_STICKY
    }

    private fun handleUnexpectedEngineStop(generation: Long, stoppedEngine: SingBoxEngine, protectionFailed: Boolean = false) {
        // Stale libbox callbacks from a previous candidate must not stop a newer tunnel.
        if (destroyed || userRequestedStop || stopping || !isCurrentStart(generation) || engine !== stoppedEngine) return
        val wasProbe = activeProbeSessionId != null
        val unsafe = protectionFailed || stoppedEngine.hasUpstreamProtectionFailure()
        if (unsafe) getSharedPreferences(STATUS_PREFS, MODE_PRIVATE).edit().putBoolean(KEY_DESIRED, false).apply()
        startGeneration.incrementAndGet()
        starting = false
        stopping = true
        pendingManualRestart = null
        cancelReconnect()
        publishStatus(STATUS_STOPPING, if (unsafe) "Ошибка защиты исходящего сокета · освобождаю туннель…"
            else "Соединение потеряно · освобождаю туннель…")
        // Native startup/shutdown owns lifecycleLock and may wait on JNI. Never wait here
        // on the service Main thread; the UI and subsequent STOP/START commands must respond.
        Thread({
            DiagnosticsStore(this).add("sing-box: неожиданная остановка ядра; освобождение на рабочем потоке")
            stopEngine()
            serviceHandler.post { finishUnexpectedCleanup(wasProbe, revoked = false, protectionFailed = unsafe) }
        }, "Vento-unexpected-stop").start()
    }

    /** Claim a failed startup on Main, before cleanup is allowed to invalidate
     * an engine. A late worker cannot tear down a later OFF/ON generation. */
    private fun handleStartupFailure(generation: Long, message: String) {
        if (destroyed || userRequestedStop || stopping || !isCurrentStart(generation)) return
        val wasProbe = activeProbeSessionId != null
        startGeneration.incrementAndGet()
        starting = false
        stopping = true
        pendingManualRestart = null
        cancelReconnect()
        publishStatus(STATUS_STOPPING, "Ошибка запуска · освобождаю туннель…")
        Thread({
            stopEngine()
            serviceHandler.post {
                finishUnexpectedCleanup(wasProbe, revoked = false, startupFailure = message)
            }
        }, "Vento-startup-failed-stop").start()
    }

    private fun finishUnexpectedCleanup(wasProbe: Boolean, revoked: Boolean,
                                        protectionFailed: Boolean = false, startupFailure: String? = null) {
        if (destroyed) return
        stopping = false
        val restart = pendingManualRestart
        val next = nativeStopNext(userRequestedStop, restart != null, wasProbe || revoked,
            protectionFailed, startupFailed = startupFailure != null)
        pendingManualRestart = null
        DiagnosticsStore(this).add("VPN_ACTION cleanup next=$next startId=$lastCommandStartId gen=${startGeneration.get()}")
        when (next) {
            NativeStopNext.STOP -> {
                publishStatus(STATUS_DISCONNECTED, if (revoked) "VPN разрешение отозвано системой" else "VPN остановлен")
                removeForegroundNotification()
                stopOwnedServiceCommand()
            }
            NativeStopNext.RESTART_MANUAL -> {
                // A manual START received during native shutdown takes precedence over reconnect.
                activeProbeSessionId = null
                val retainedAutoId = restart?.getStringExtra(EXTRA_AUTO_RUN_ID)
                if (retainedAutoId != null && !autoRuns.mayStart(retainedAutoId)) {
                    // This is the actual retained command after its engine was
                    // released, not an arbitrary stale intent. No restart.
                    getSharedPreferences(STATUS_PREFS, MODE_PRIVATE).edit().putBoolean(KEY_DESIRED, false).apply()
                    publishStatus(STATUS_DISCONNECTED, "AUTO отменён")
                    removeForegroundNotification()
                    stopOwnedServiceCommand()
                    return
                }
                // Continue on the serialized command path, not through an
                // asynchronous self-intent that could arrive after a later OFF.
                // Keep the actual delivered startId for eventual stopSelfResult.
                onStartCommand(checkNotNull(restart), 0, 0)
            }
            NativeStopNext.PROTECTION_FAILED -> {
                activeProbeSessionId = null
                DiagnosticsStore(this).add("VPN: ошибка protect(); переподключение без команды пользователя запрещено")
                publishStatus(STATUS_FAILED, "Android не защитил исходящий сокет VPN")
                removeForegroundNotification()
                stopOwnedServiceCommand()
            }
            NativeStopNext.STARTUP_FAILED -> {
                activeProbeSessionId = null
                publishStatus(STATUS_FAILED, checkNotNull(startupFailure))
                removeForegroundNotification()
                stopOwnedServiceCommand()
            }
            NativeStopNext.PROBE_FAILED -> {
                DiagnosticsStore(this).add("HTTPS probe: временный туннель остановился; переподключение не запускаю")
                publishStatus(STATUS_FAILED, "Временная HTTPS-проверка остановлена")
            }
            NativeStopNext.RECONNECT -> {
                val attempt = ++reconnectAttempts
                val delayMillis = (2_000L shl (attempt - 1).coerceAtMost(4)).coerceAtMost(30_000L)
                val delaySeconds = delayMillis / 1_000L
                val reconnectGeneration = startGeneration.get()
                publishStatus(STATUS_CONNECTING, "Соединение потеряно · переподключение через ${delaySeconds} с")
                updateNotification("Переподключение через ${delaySeconds} с")
                DiagnosticsStore(this).add("Автопереподключение: попытка $attempt через ${delaySeconds} с")
                cancelReconnect()
                val task = Runnable {
                    reconnectRunnable = null
                    if (!destroyed && !userRequestedStop && !stopping && isCurrentStart(reconnectGeneration)) {
                        onStartCommand(Intent(this, VentoVpnService::class.java).setAction(ACTION_RECONNECT), 0, 0)
                    }
                }
                reconnectRunnable = task
                serviceHandler.postDelayed(task, delayMillis)
            }
        }
    }

    private fun stopOwnedServiceCommand() {
        val delivered = lastCommandStartId
        // Never use unqualified stopSelf() here: Android may have accepted a
        // newer explicit command but not called onStartCommand yet. The
        // last delivered ID protects that queued command from this cleanup.
        val stopped = delivered > 0 && stopSelfResult(delivered)
        DiagnosticsStore(this).add("VPN_ACTION cleanup service-stop startId=$delivered accepted=$stopped")
    }

    private fun retainManualStart(original: Intent?, sourceKey: String, manualBinding: String?) =
        (original?.let { Intent(it) } ?: Intent(this, VentoVpnService::class.java))
            .setAction(ACTION_START)
            .putExtra(EXTRA_POLICY_SOURCE_KEY, sourceKey)
            .putExtra(EXTRA_MANUAL_SELECTOR, manualBinding.orEmpty())

    private fun cancelReconnect() {
        reconnectRunnable?.let(serviceHandler::removeCallbacks)
        reconnectRunnable = null
    }

    private fun publishTransitionRefused() {
        // Do not call publishStatus(CONNECTED, ...) with selected(), because the
        // engine still owns the previous profile and its verified/unverified state.
        val prefs = getSharedPreferences(STATUS_PREFS, MODE_PRIVATE)
        val state = prefs.getString(KEY_STATE, STATUS_DISCONNECTED) ?: STATUS_DISCONNECTED
        // The rejected command must not leave the selected profile different from the live engine.
        val activeId = prefs.getString(KEY_ACTIVE_PROFILE_ID, null)
        if (activeId != null) runCatching {
            val store = VpnProfileStore(this)
            val activeBinding = prefs.getString(KEY_ACTIVE_MANUAL_SELECTOR, null)
            if (activeBinding != null) store.restoreActiveManualSelection(activeBinding, activeId)
            else if (store.selected()?.identity != activeId || store.currentManualBinding() != null)
                store.profiles().firstOrNull { it.identity == activeId }?.let { store.select(it) }
        }
        val activeSource = prefs.getString(KEY_ACTIVE_SOURCE_KEY, "").orEmpty()
        val subscriptions = getSharedPreferences("vento_subscriptions", MODE_PRIVATE)
        val activeUrl = subscriptions.getStringSet("urls", emptySet()).orEmpty()
            .firstOrNull { SubscriptionKey.stable(it) == activeSource }
        val selection = subscriptions.edit()
        if (activeUrl != null) selection.putString("home_last_selected_subscription", activeUrl)
        else selection.remove("home_last_selected_subscription")
        selection.apply()
        prefs.edit().putString(KEY_DESIRED_SOURCE_KEY, activeSource).apply()
        TransitionProtection.endHandover(this, TransitionProtection.MANUAL)
        prefs.edit().putString(KEY_MESSAGE, TransitionProtection.BLOCKED_MESSAGE)
            .putLong(KEY_UPDATED_AT, System.currentTimeMillis()).apply()
        DiagnosticsStore(this).add("VPN_ACTION transition_guard_blocked state=$state")
        sendBroadcast(Intent(ACTION_STATUS).setPackage(packageName)
            .putExtra(EXTRA_STATE,state).putExtra(EXTRA_MESSAGE,TransitionProtection.BLOCKED_MESSAGE))
    }

    private fun publishStatus(state: String, message: String, activeProfile: VpnProfile? = null,
                              activeSourceKey: String = "", activeGroup: ProviderAutoGroupTarget? = null,
                              activeManualBinding: String? = null) {
        val statusPrefs = getSharedPreferences(STATUS_PREFS, MODE_PRIVATE)
        val editor = statusPrefs.edit()
            .putString(KEY_STATE, state)
            .putString(KEY_MESSAGE, message)
            .putLong(KEY_UPDATED_AT, System.currentTimeMillis())
        when (state) {
            STATUS_CONNECTED, STATUS_TUN_READY -> {
                if (activeProbeSessionId != null) editor.putString(KEY_ACTIVE_PROBE_SESSION_ID, activeProbeSessionId)
                else editor.remove(KEY_ACTIVE_PROBE_SESSION_ID)
                // Persist the exact active profile; only STATUS_CONNECTED implies HTTPS proof.
                (activeProfile ?: VpnProfileStore(this).selected())?.let { profile ->
                    editor.putString(KEY_ACTIVE_PROFILE_ID, profile.identity)
                    editor.putString(KEY_ACTIVE_PROFILE_NAME, profile.name)
                    editor.putString(KEY_ACTIVE_SOURCE_KEY, activeSourceKey)
                        .putString(KEY_ACTIVE_MANUAL_SELECTOR, activeManualBinding)
                    // Only the explicit current engine report may pin a durable
                    // reconnect target. Never pin a temporary HTTPS probe or a UI fallback.
                    if (activeProbeSessionId == null && activeProfile != null &&
                        statusPrefs.getBoolean(KEY_DESIRED, false)) {
                        editor.putString(KEY_DESIRED_PROFILE_ID, profile.identity)
                        editor.putString(KEY_DESIRED_SOURCE_KEY, activeSourceKey)
                            .putString(KEY_DESIRED_MANUAL_SELECTOR, activeManualBinding)
                        if (activeGroup != null) editor.putString(KEY_DESIRED_GROUP_TAG, activeGroup.tag)
                            .putString(KEY_DESIRED_GROUP_FINGERPRINT, activeGroup.fingerprint)
                        else editor.remove(KEY_DESIRED_GROUP_TAG).remove(KEY_DESIRED_GROUP_FINGERPRINT)
                    }
                }
                // Keep the TUN activation timestamp across verification and UI navigation.
                if (statusPrefs.getLong(KEY_CONNECTED_AT, 0L) <= 0L) {
                    editor.putLong(KEY_CONNECTED_AT, System.currentTimeMillis())
                }
            }
            STATUS_STOPPING, STATUS_DISCONNECTED, STATUS_FAILED -> {
                // A failed startup has stopped the engine. Leaving desired=true here
                // prevented subsequent headless URLTest/AUTO probes indefinitely.
                if (state == STATUS_FAILED) editor.putBoolean(KEY_DESIRED, false)
                    .remove(KEY_DESIRED_PROFILE_ID).remove(KEY_DESIRED_GROUP_TAG).remove(KEY_DESIRED_GROUP_FINGERPRINT).remove(KEY_DESIRED_MANUAL_SELECTOR)
                if (state == STATUS_DISCONNECTED && !statusPrefs.getBoolean(KEY_DESIRED, false))
                    editor.remove(KEY_DESIRED_PROFILE_ID).remove(KEY_DESIRED_GROUP_TAG).remove(KEY_DESIRED_GROUP_FINGERPRINT).remove(KEY_DESIRED_MANUAL_SELECTOR)
                editor.remove(KEY_ACTIVE_PROBE_SESSION_ID)
                editor.remove(KEY_CONNECTED_AT)
                editor.remove(KEY_ACTIVE_PROFILE_ID)
                editor.remove(KEY_ACTIVE_PROFILE_NAME)
                editor.remove(KEY_ACTIVE_SOURCE_KEY).remove(KEY_ACTIVE_MANUAL_SELECTOR)
            }
        }
        editor.apply()
        if (state in setOf(STATUS_CONNECTED, STATUS_TUN_READY, STATUS_FAILED))
            TransitionProtection.endHandover(this, TransitionProtection.MANUAL)
        DiagnosticsStore(this).add("VPN_ACTION build=${com.vento.vpn.BuildConfig.CI_RUN_NUMBER} state=$state")
        sendBroadcast(Intent(ACTION_STATUS).setPackage(packageName)
            .putExtra(EXTRA_STATE, state).putExtra(EXTRA_MESSAGE, message))
    }

    private fun updateNotification(message: String) {
        getSystemService(NotificationManager::class.java).notify(NOTIFICATION_ID, buildNotification(message))
    }

    private fun runOnUiThread(action: () -> Unit) {
        android.os.Handler(mainLooper).post(action)
    }

    private fun isCurrentStart(generation: Long): Boolean = startGeneration.get() == generation

    private fun stopEngine() {
        LanSharing.stop("VPN остановлен · раздача выключена")
        synchronized(lifecycleLock) {
            startGeneration.incrementAndGet()
            starting = false
            val current = engine
            engine = null
            try {
                current?.stop()
            } catch (error: Exception) {
                Log.w(TAG, "sing-box stop failed", error)
                DiagnosticsStore(this).add("sing-box: ошибка остановки ${error.javaClass.simpleName}")
            }
        }
    }

    private fun removeForegroundNotification() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } else {
            @Suppress("DEPRECATION")
            stopForeground(true)
        }
    }

    override fun onBind(intent: Intent): IBinder? = super.onBind(intent)

    override fun onRevoke() {
        autoRuns.revoke()
        LanSharing.stop("VPN отозван · раздача выключена")
        // Android has already deactivated the interface. Invalidate the current
        // generation immediately, then serialize flags with onStartCommand.
        userRequestedStop = true
        startGeneration.incrementAndGet()
        runOnUiThread {
            if (destroyed) return@runOnUiThread
            userRequestedStop = true
            starting = false
            pendingManualRestart = null
            acceptedAutoRunId = null
            getSharedPreferences(STATUS_PREFS, MODE_PRIVATE).edit().putBoolean(KEY_DESIRED, false).apply()
            TransitionProtection.endHandover(this)
            cancelReconnect()
            if (!stopping) {
                stopping = true
                publishStatus(STATUS_STOPPING, "VPN разрешение отозвано системой")
                Thread({
                    stopEngine()
                    serviceHandler.post { finishUnexpectedCleanup(wasProbe = false, revoked = true) }
                }, "Vento-vpn-revoke").start()
            }
            // The default onRevoke only calls stopSelf(). Our cleanup completion does
            // that after releasing the native engine, not before.
        }
    }

    override fun onDestroy() {
        DiagnosticsStore(this).add("VPN_ACTION destroy startId=$lastCommandStartId gen=${startGeneration.get()} starting=$starting stopping=$stopping")
        LanSharing.stop("VPN остановлен · раздача выключена")
        destroyed = true
        cancelReconnect()
        // Normal stop/revoke/reconnect workers have already released the engine;
        // avoid acquiring its potentially contended lock on the ordinary destroy path.
        try {
            if (engine != null || starting || stopping) stopEngine()
        } finally {
            synchronized(serviceProcessLock) {
                if (liveService === this) { liveService = null; serviceLive = false }
            }
            reconcileOrphanedStatus(this)
            QuickTileCommands.lifecycle.changed()
            WidgetCommands.refresh(this)
            super.onDestroy()
        }
    }

    private fun buildNotification(status: String): Notification {
        createNotificationChannel()
        val openApp = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val stop = PendingIntent.getService(
            this,
            1,
            Intent(this, VentoVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
                .setSmallIcon(android.R.drawable.stat_sys_warning)
                .setContentTitle("Vento · sing-box")
                .setContentText(status)
                .setContentIntent(openApp)
                .addAction(Notification.Action.Builder(null, "Остановить", stop).build())
                .setOngoing(true)
                .build()
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
                .setSmallIcon(android.R.drawable.stat_sys_warning)
                .setContentTitle("Vento · sing-box")
                .setContentText(status)
                .setContentIntent(openApp)
                .setOngoing(true)
                .build()
        }
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                "VPN service",
                NotificationManager.IMPORTANCE_LOW
            )
            getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
        }
    }

    companion object {
        const val ACTION_START = "com.vento.vpn.action.START_TUN"
        const val ACTION_STOP = "com.vento.vpn.action.STOP_TUN"
        const val ACTION_STATUS = "com.vento.vpn.action.STATUS"
        const val EXTRA_STATE = "state"
        const val EXTRA_MESSAGE = "message"
        const val STATUS_CONNECTING = "connecting"
        const val STATUS_STOPPING = "stopping"
        const val STATUS_CONNECTED = "connected"
        const val STATUS_TUN_READY = "tun_ready"
        const val STATUS_FAILED = "failed"
        const val STATUS_DISCONNECTED = "disconnected"
        const val STATUS_PREFS = "vento_vpn_status"
        const val KEY_STATE = "state"
        const val KEY_MESSAGE = "message"
        const val KEY_ACTIVE_PROFILE_ID = "active_profile_id"
        const val KEY_ACTIVE_SOURCE_KEY = "active_policy_source"
        internal const val KEY_ACTIVE_MANUAL_SELECTOR = "active_manual_selector"
        internal const val KEY_DESIRED_SOURCE_KEY = "desired_policy_source"
        internal const val KEY_DESIRED_PROFILE_ID = "desired_profile_id"
        internal const val KEY_DESIRED_GROUP_TAG = "desired_provider_group_tag"
        internal const val KEY_DESIRED_GROUP_FINGERPRINT = "desired_provider_group_fingerprint"
        internal const val KEY_DESIRED_MANUAL_SELECTOR = "desired_manual_selector"
        internal const val EXTRA_PROVIDER_GROUP_TAG = "provider_group_tag"
        internal const val EXTRA_PROVIDER_GROUP_FINGERPRINT = "provider_group_fingerprint"
        const val EXTRA_POLICY_SOURCE_KEY = "policy_source_key"
        const val EXTRA_EXPECTED_PROFILE_ID = "expected_profile_id"
        internal const val EXTRA_MANUAL_SELECTOR = "expected_manual_selector"
        const val KEY_ACTIVE_PROBE_SESSION_ID = "active_probe_session_id"
        const val KEY_PROBE_CANCELLED_SESSION_ID = "probe_cancelled_session_id"
        const val KEY_MANUAL_COMMAND_GENERATION = "manual_command_generation"
        const val EXTRA_PROBE_COMMAND_GENERATION = "probe_command_generation"
        const val EXTRA_PROBE_SESSION_ID = "probe_session_id"
        const val EXTRA_START_REQUEST_ELAPSED = "start_request_elapsed"
        const val EXTRA_REQUIRE_VERIFIED = "require_verified"
        internal const val EXTRA_AUTO_RUN_ID = "auto_run_id"
        const val EXTRA_PROTECTED_TRANSITION = "protected_transition"
        const val EXTRA_KEEP_HANDOVER = "keep_route_handover"
        private const val KEY_REQUIRE_VERIFIED = "require_verified"
        const val KEY_ACTIVE_PROFILE_NAME = "active_profile_name"
        const val KEY_UPDATED_AT = "updated_at"
        const val KEY_CONNECTED_AT = "connected_at"
        internal const val KEY_DESIRED = "desired_connection"
        private val serviceProcessLock = Any()
        @Volatile internal var serviceLive = false
            private set
        @Volatile private var liveService: VentoVpnService? = null

        /** Actual Android policy, not a local toggle or guessed Settings value. */
        internal fun systemLockdownConfirmed(): Boolean {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return false
            val service = liveService ?: return false
            return !service.destroyed && runCatching { service.isAlwaysOn && service.isLockdownEnabled }.getOrDefault(false)
        }

        /**
         * A diagnostic/update may use only this manual TUN or its explicitly
         * owned probe session. Capture the native engine, VPN Network and
         * lifecycle generation together; never accept an arbitrary VPN on the
         * device or fall back to a physical network after a restart.
         */
        internal fun ownVpnRequestLease(context: Context, expectedProfileId: String? = null,
                                        expectedProbeSession: String? = null, requireVerified: Boolean = false): VpnRequestLease? {
            val service = liveService ?: return null
            val candidate = service.engine ?: return null
            val generation = service.startGeneration.get()
            val prefs = context.getSharedPreferences(STATUS_PREFS, Context.MODE_PRIVATE)
            fun sameOwner(): Boolean =
                liveService === service && service.serviceLiveInstance() &&
                    service.engine === candidate && service.startGeneration.get() == generation &&
                    service.activeProbeSessionId == expectedProbeSession &&
                    prefs.getString(KEY_ACTIVE_PROBE_SESSION_ID, null) == expectedProbeSession &&
                    prefs.getString(KEY_STATE, STATUS_DISCONNECTED) in (if(requireVerified)setOf(STATUS_CONNECTED) else setOf(STATUS_CONNECTED, STATUS_TUN_READY)) &&
                    (expectedProfileId == null || prefs.getString(KEY_ACTIVE_PROFILE_ID, null) == expectedProfileId)
            if (!sameOwner()) return null
            val network = candidate.currentVpnProbeNetwork() ?: return null
            fun valid() = sameOwner() && candidate.currentVpnProbeNetwork() == network
            val transport=candidate.capturePinnedVpnTransport(network,::valid)?:return null
            return VpnRequestLease(network,transport,::valid).takeIf { it.isCurrent() }
        }


        /** No diagnostics/updates fallback, even if app routing or server changes.
         * LAN outbound sockets are created only by the exact verified live TUN.
         * Protect is intentionally exposed solely for inbound LAN socket FDs. */
        internal fun verifiedLanRoute(context:Context):VerifiedLanRoute? {
            val service=liveService ?:return null
            val candidate=service.engine ?:return null
            val config=candidate.captureLanSharingConfig() ?:return null
            val prefs=context.getSharedPreferences(STATUS_PREFS,Context.MODE_PRIVATE)
            val activeId=prefs.getString(KEY_ACTIVE_PROFILE_ID,null) ?:return null
            val generation=prefs.getLong(KEY_MANUAL_COMMAND_GENERATION,0L)
            val lease=ownVpnRequestLease(context,expectedProfileId=activeId,requireVerified=true) ?:return null
            fun current()=liveService===service && service.engine===candidate && service.serviceLiveInstance() &&
                candidate.isLanSharingConfigCurrent(config) &&
                prefs.getString(KEY_STATE,null)==STATUS_CONNECTED && prefs.getBoolean(KEY_DESIRED,false) &&
                prefs.getLong(KEY_MANUAL_COMMAND_GENERATION,0L)==generation &&
                !TransitionProtection.handoverInProgress(context) && lease.isCurrent()
            if(!current())return null
            return object:VerifiedLanRoute{
                override fun isCurrent()=runCatching{current()}.getOrDefault(false)
                override fun resolve(host:String):List<java.net.InetAddress>{
                    check(isCurrent())
                    val addresses=lease.resolve(host)
                    check(isCurrent());return addresses
                }
                override fun newSocket():java.net.Socket {
                    check(isCurrent())
                    val socket=lease.socketFactory.createSocket()
                    if(!isCurrent()){socket.close();error("VPN changed")}
                    return socket
                }
                override fun protectInbound(fd:java.io.FileDescriptor):Boolean=runCatching{
                    if(!isCurrent())false else android.os.ParcelFileDescriptor.dup(fd).use{
                        service.protect(it.fd) && isCurrent()
                    }
                }.getOrDefault(false)
            }
        }

        /** Persist a rejected pre-dispatch command across Activity recreation.
         * A live service owns its status even if another UI command fails. */
        internal fun recordUnstartedCommandFailure(context: Context, message: String): Boolean =
            synchronized(serviceProcessLock) {
                val prefs = context.getSharedPreferences(STATUS_PREFS, Context.MODE_PRIVATE)
                val state = prefs.getString(KEY_STATE, STATUS_DISCONNECTED) ?: STATUS_DISCONNECTED
                if (!canRecordUnstartedCommandFailure(state, prefs.getBoolean(KEY_DESIRED, false), serviceLive)) {
                    return@synchronized false
                }
                prefs.edit().putString(KEY_STATE, STATUS_FAILED)
                    .putString(KEY_MESSAGE, message)
                    .putBoolean(KEY_DESIRED, false)
                    .putLong(KEY_UPDATED_AT, System.currentTimeMillis())
                    .remove(KEY_DESIRED_PROFILE_ID).remove(KEY_DESIRED_GROUP_TAG)
                    .remove(KEY_DESIRED_GROUP_FINGERPRINT).remove(KEY_DESIRED_MANUAL_SELECTOR)
                    .remove(KEY_ACTIVE_PROFILE_ID).remove(KEY_ACTIVE_PROFILE_NAME)
                    .remove(KEY_ACTIVE_SOURCE_KEY).remove(KEY_ACTIVE_MANUAL_SELECTOR)
                    .remove(KEY_ACTIVE_PROBE_SESSION_ID).remove(KEY_CONNECTED_AT)
                    .apply()
                true
            }

        /**
         * Both the Activity and the VPN service live in the same process. Recover
         * a persisted busy flag after a process was killed/replaced; do not clear
         * live service state or a real in-flight connection.
         */
        internal fun reconcileOrphanedStatus(context: Context): Unit = synchronized(serviceProcessLock) {
            val prefs = context.getSharedPreferences(STATUS_PREFS, Context.MODE_PRIVATE)
            val state = prefs.getString(KEY_STATE, STATUS_DISCONNECTED) ?: STATUS_DISCONNECTED
            val desired = prefs.getBoolean(KEY_DESIRED, false)
            val recovered = recoverVpnState(state, desired, serviceLive)
            if (!serviceLive) TransitionProtection.reconcileOrphanedHandover(context)
            if (recovered.state != state || recovered.desired != desired) {
                val editor = prefs.edit().putBoolean(KEY_DESIRED, recovered.desired)
                if (recovered.state != state) {
                    editor.putString(KEY_STATE, recovered.state)
                        .putString(KEY_MESSAGE, "VPN остановлен · состояние восстановлено")
                        .putLong(KEY_UPDATED_AT, System.currentTimeMillis())
                        .remove(KEY_ACTIVE_PROFILE_ID).remove(KEY_ACTIVE_PROFILE_NAME).remove(KEY_ACTIVE_SOURCE_KEY).remove(KEY_ACTIVE_MANUAL_SELECTOR)
                        .remove(KEY_ACTIVE_PROBE_SESSION_ID).remove(KEY_CONNECTED_AT)
                }
                editor.apply()
                DiagnosticsStore(context).add("VPN_ACTION build=${com.vento.vpn.BuildConfig.CI_RUN_NUMBER} recover state=$state -> ${recovered.state} desired=${recovered.desired}")
                if (recovered.state != state) {
                    context.sendBroadcast(Intent(ACTION_STATUS).setPackage(context.packageName)
                        .putExtra(EXTRA_STATE, recovered.state)
                        .putExtra(EXTRA_MESSAGE, "VPN остановлен · состояние восстановлено"))
                }
            }
        }
        const val ACTION_RECONNECT = "com.vento.vpn.action.RECONNECT"
        private const val TAG = "VentoVpnService"
        private const val CHANNEL_ID = "vento_vpn"
        private const val NOTIFICATION_ID = 7101
    }
}
