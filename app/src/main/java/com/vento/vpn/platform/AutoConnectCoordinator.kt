package com.vento.vpn.platform

import android.content.Context
import android.content.Intent
import android.os.SystemClock
import com.vento.vpn.core.profile.AutoCandidateChoice
import com.vento.vpn.core.profile.AutoCandidateScope
import com.vento.vpn.core.profile.AutoUpstream
import com.vento.vpn.core.profile.ProviderAutoGroupTarget
import com.vento.vpn.core.profile.VpnProfile
import com.vento.vpn.core.profile.VpnProfileStore
import com.vento.vpn.core.profile.matchesAnyStoredIdentity
import com.vento.vpn.core.diagnostics.DiagnosticsStore
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Ranks the requested global or subscription scope and validates real VPN candidates.
 * The service's normal full-route connectivity check remains the connection acceptance test.
 */
enum class AutoConnectMode { FAST, FASTEST }

class AutoConnectCoordinator private constructor(
    private val context: Context,
    private val lease: AutoRunRegistry.Lease,
    private val mode: AutoConnectMode,
    private val scope: AutoCandidateScope,
    private val switchFromActive: Boolean,
    private val progressCallback: (String) -> Unit,
    private val onFinished: (Boolean, String, AutoCandidateChoice?) -> Unit
) {
    private val store = VpnProfileStore(context)
    private val statusPrefs = context.getSharedPreferences(VentoVpnService.STATUS_PREFS, Context.MODE_PRIVATE)
    private val pingPrefs = context.getSharedPreferences("vento_server_ping", Context.MODE_PRIVATE)
    private val diagnostics = DiagnosticsStore(context)
    @Volatile private var protectedAuto = false
    private fun isCancelled(): Boolean = lease.cancelled.get() || !autoRuns.owns(lease) || (protectedAuto &&
        !TransitionProtection.handoverOwnedBy(context, TransitionProtection.AUTO))
    private fun scopedProfiles(allowed: Set<String>): List<VpnProfile> {
        val storedProfiles = store.profiles()
        val currentIdentities = storedProfiles.mapTo(mutableSetOf()) { it.identity }
        val order = allowed.withIndex().associate { it.value to it.index }
        return storedProfiles.filter { it.matchesAnyStoredIdentity(allowed, currentIdentities) }
            .sortedBy { order[it.identity] ?: Int.MAX_VALUE }
    }
    private fun log(message: String) { diagnostics.add("AUTO: $message") }
    private fun requireCurrentProviderGroup(candidate: String? = null) {
        val target = scope.providerGroup ?: return
        val source = scope.subscriptionUrl?.let(SubscriptionKey::stable).orEmpty()
        check(providerAutoGroupCurrent(context, source, target, candidate)) {
            "Группа AUTO изменилась. Выберите её заново."
        }
    }


    private var terminalMessage = "AUTO завершён"
    private var finished = false
    private var finishedWithSuccess = false

    private fun onProgress(message: String) {
        autoRuns.progress(lease, message)
        if (!isCancelled()) progressCallback(message)
    }

    fun run() {
        Thread({
          try {
            VentoVpnService.reconcileOrphanedStatus(context)
            log("Запуск AUTO mode=$mode scope_count=${scope.identities.size} ordered_fallback=${scope.orderedFallback}")
            val policyStore = com.vento.vpn.core.profile.XrayRuntimePolicyStore(context)
            // Capture the engine's accepted pair and logical AUTO row atomically.
            // A browsed row is never a substitute for an active endpoint that
            // disappeared from storage, nor for a missing publication source.
            val initialStatus = statusPrefs.all
            val initialState = initialStatus[VentoVpnService.KEY_STATE] as? String
                ?: VentoVpnService.STATUS_DISCONNECTED
            val initiallyActive = initialState in setOf(VentoVpnService.STATUS_CONNECTED, VentoVpnService.STATUS_TUN_READY)
            val activeId = initialStatus[VentoVpnService.KEY_ACTIVE_PROFILE_ID] as? String
            val acceptedSource = initialStatus[VentoVpnService.KEY_ACTIVE_SOURCE_KEY] as? String
            val originalManual = initialStatus[VentoVpnService.KEY_ACTIVE_MANUAL_SELECTOR] as? String
            val originalGroupTag = initialStatus[VentoVpnService.KEY_DESIRED_GROUP_TAG] as? String
            val originalGroupFingerprint = initialStatus[VentoVpnService.KEY_DESIRED_GROUP_FINGERPRINT] as? String
            val originalGroup = if (originalGroupTag != null && originalGroupFingerprint != null)
                ProviderAutoGroupTarget(originalGroupTag, originalGroupFingerprint) else null
            // The currently browsed profile/source are not the engine's rollback target.
            val initialBrowseId = store.selected()?.identity
            val initialBrowseSource = policyStore.selectedSourceKey().orEmpty()
            val original = runCatching {
                if (initiallyActive) store.profiles().singleOrNull { it.identity == activeId }
                else store.selected()
            }.getOrNull()
            val originalSourceKey = if (initiallyActive) acceptedSource.orEmpty()
                else policyStore.selectedSourceKey().orEmpty()
            fun acceptedPairStillCurrent(): Boolean {
                val current = statusPrefs.all
                return initiallyActive && original != null && acceptedSource != null &&
                    initialStatus[VentoVpnService.KEY_DESIRED] == true &&
                    initialStatus[VentoVpnService.KEY_ACTIVE_PROBE_SESSION_ID] == null &&
                    initialStatus[VentoVpnService.KEY_DESIRED_PROFILE_ID] == activeId &&
                    initialStatus[VentoVpnService.KEY_DESIRED_SOURCE_KEY] == acceptedSource &&
                    (originalGroupTag == null) == (originalGroupFingerprint == null) &&
                    initialStatus[VentoVpnService.KEY_DESIRED_MANUAL_SELECTOR] == originalManual &&
                    (originalManual == null || originalGroup == null) &&
                    listOf(VentoVpnService.KEY_STATE, VentoVpnService.KEY_ACTIVE_PROFILE_ID,
                        VentoVpnService.KEY_ACTIVE_SOURCE_KEY, VentoVpnService.KEY_DESIRED,
                        VentoVpnService.KEY_DESIRED_PROFILE_ID, VentoVpnService.KEY_DESIRED_SOURCE_KEY,
                        VentoVpnService.KEY_DESIRED_GROUP_TAG, VentoVpnService.KEY_DESIRED_GROUP_FINGERPRINT,
                        VentoVpnService.KEY_ACTIVE_MANUAL_SELECTOR, VentoVpnService.KEY_DESIRED_MANUAL_SELECTOR,
                        VentoVpnService.KEY_ACTIVE_PROBE_SESSION_ID, VentoVpnService.KEY_MANUAL_COMMAND_GENERATION)
                        .all { current[it] == initialStatus[it] }
            }
            fun originalManualCurrent(): Boolean = originalManual == null ||
                (original != null && store.validatesManualBinding(originalManual, original.identity, originalSourceKey, requireSelected = false))
            var switchedFromActive = false
            var ownsAttempt = false
            try {
                if (TransitionProtection.handoverInProgress(context)) {
                    finish(false, "Дождитесь завершения текущего переключения VPN.")
                    return@Thread
                }
                if (scope.identities.isEmpty()) {
                    finish(false, "Нет серверов для AUTO в выбранной области.")
                    return@Thread
                }
                requireCurrentProviderGroup()
                val autoStarted = SystemClock.elapsedRealtime()
                val autoDeadline = autoStarted + AUTO_TOTAL_BUDGET_MS

                fun missingPoolMessage(upstream: AutoUpstream): String = when {
                    upstream == AutoUpstream.UNAVAILABLE -> "Нет физической сети Wi-Fi или мобильной связи."
                    !scope.filterByUpstream -> "Нет сохранённых серверов в выбранной группе AUTO."
                    upstream == AutoUpstream.CELLULAR ->
                        if (scope.subscriptionUrl != null) "Нет LTE-серверов в открытой подписке. AUTO не перейдёт к другим подпискам."
                        else "Нет LTE-серверов среди отдельных профилей."
                    else ->
                        if (scope.subscriptionUrl != null) "Нет обычных серверов для Wi-Fi в открытой подписке."
                        else "Нет обычных серверов для Wi-Fi среди отдельных профилей."
                }

                // Determine the actual upstream before stopping an existing connection so
                // an unavailable matching pool never interrupts a working manual VPN.
                var physicalNetwork = AndroidDefaultNetworkMonitor.findPhysicalNetwork(context)
                var upstream = AndroidDefaultNetworkMonitor.autoUpstream(context, physicalNetwork)
                var effectiveCandidates = scope.candidatesFor(upstream)
                var all = scopedProfiles(effectiveCandidates.keys)
                if (all.isEmpty()) {
                    finish(false, missingPoolMessage(upstream))
                    return@Thread
                }

                val stateBeforeSearch = statusPrefs.getString(VentoVpnService.KEY_STATE, VentoVpnService.STATUS_DISCONNECTED)
                if (stateBeforeSearch in setOf(VentoVpnService.STATUS_CONNECTED, VentoVpnService.STATUS_TUN_READY) && switchFromActive) {
                    if (isCancelled()) {
                        finish(false, "Автоподключение отменено.")
                        return@Thread
                    }
                    if (TransitionProtection.blocksTransition(context)) {
                        finish(false, TransitionProtection.BLOCKED_MESSAGE)
                        return@Thread
                    }
                    // Do not tear down a session that changed while preparing AUTO,
                    // or one whose accepted profile/source cannot be restored.
                    if (!acceptedPairStillCurrent()) {
                        finish(false, "Текущее подключение изменилось. Повторите AUTO.")
                        return@Thread
                    }
                    if (originalGroup != null && !providerAutoGroupCurrent(context,
                            originalSourceKey, originalGroup, original?.identity)) {
                        finish(false, "Исходная группа AUTO изменилась. Выберите сервер заново.")
                        return@Thread
                    }
                    if (!originalManualCurrent()) {
                        finish(false, "Исходная группа выбора изменилась. Выберите сервер заново.")
                        return@Thread
                    }
                    // Keep the app-owned direct-IO gate closed over every native attempt.
                    requireCurrentProviderGroup()
                    if (!TransitionProtection.beginAutoHandover(context)) {
                        finish(false, "Дождитесь завершения текущего переключения VPN.")
                        return@Thread
                    }
                    protectedAuto = true
                    onProgress("Auto: переключаю текущий VPN…")
                    if (!stopAndWait(protectedTransition = true)) {
                        finish(false, if (TransitionProtection.blocksTransition(context)) TransitionProtection.BLOCKED_MESSAGE
                            else "Не удалось остановить текущий VPN. AUTO не запущен.")
                        return@Thread
                    }
                    switchedFromActive = true
                } else if (stateBeforeSearch !in setOf(VentoVpnService.STATUS_DISCONNECTED, VentoVpnService.STATUS_FAILED)) {
                    finish(false, "Дождитесь завершения текущего подключения.")
                    return@Thread
                } else {
                    onProgress("AUTO: поиск до запуска VPN · соединение ещё не подтверждено")
                }

                // Fast, network-bound TCP pre-scan: one bounded parallel batch.
                // This is only a ranking hint;
                // the normal VPN service remains the final protocol/connectivity test.
                // Recheck after STOP: Android may have switched Wi-Fi/LTE while the
                // tunnel was being torn down. Use the same physical handle for the TCP scan.
                val scanNetwork = AndroidDefaultNetworkMonitor.findPhysicalNetwork(context)
                val scanUpstream = AndroidDefaultNetworkMonitor.autoUpstream(context, scanNetwork)
                if (scanNetwork != physicalNetwork || scanUpstream != upstream) {
                    physicalNetwork = scanNetwork
                    upstream = scanUpstream
                    effectiveCandidates = scope.candidatesFor(upstream)
                    all = scopedProfiles(effectiveCandidates.keys)
                }
                if (scanNetwork == null || all.isEmpty()) {
                    finish(false, missingPoolMessage(upstream))
                    return@Thread
                }
                // Transport class alone is insufficient: a new Wi-Fi/LTE
                // Network handle may replace the old one without changing type.
                // All pre-scan evidence and the eventual winner belong to the
                // exact physical network captured for this run.
                fun sameUpstream(): Boolean {
                    return matchesAutoPhysicalNetwork(scanNetwork, upstream, "scan_or_publication")
                }

                val networkLabel = when (upstream) {
                    AutoUpstream.WIFI -> "Wi-Fi"
                    AutoUpstream.CELLULAR -> "Мобильная сеть LTE"
                    AutoUpstream.OTHER -> "Обычная сеть"
                    AutoUpstream.UNAVAILABLE -> "Нет сети"
                }
                val poolLabel = when {
                    scope.orderedFallback -> "резерв по порядку провайдера"
                    !scope.filterByUpstream -> "выбранная группа"
                    upstream == AutoUpstream.CELLULAR -> "LTE-серверы"
                    else -> "обычные серверы"
                }
                log("network=$upstream pool=$poolLabel eligible=${all.size} ordinary=${scope.ordinaryCandidates.size} cellular=${scope.cellularCandidates.size}")
                val freshnessCutoff = System.currentTimeMillis() - PING_FRESHNESS_MS
                onProgress("Auto: $networkLabel · $poolLabel · ${all.size}")
                requireCurrentProviderGroup()
                val scanStarted = SystemClock.elapsedRealtime()
                val tcpLatencies = if (scope.orderedFallback) emptyMap()
                    else scanTcpCandidates(all.filterNot { isUdpAutoProtocol(it.protocol) }, scanNetwork, ::sameUpstream)
                log("CONNECT_TIMING stage=auto_tcp_scan mode=$mode ms=${SystemClock.elapsedRealtime() - scanStarted} completed=${tcpLatencies.size}")

                if (isCancelled()) {
                    finish(false, "Автоподключение отменено.")
                    return@Thread
                }

                val evidence = all.map { profile ->
                    val id = profile.identity
                    val udp = isUdpAutoProtocol(profile.protocol)
                    val proxyAt = pingPrefs.getLong("${id}:outbound_probe_checked_at", 0L)
                    val proxyLabel = pingPrefs.getString("${id}:outbound_probe_result", "").orEmpty()
                    val httpsAt = pingPrefs.getLong("${id}:https_checked_at", 0L)
                    val tcpAt = pingPrefs.getLong("${id}:checked_at", 0L)
                    AutoCandidateEvidence(
                        identity = id,
                        udp = udp,
                        tcpMillis = tcpLatencies[id].takeUnless { udp },
                        cachedProxyMillis = proxyLabel.substringBefore(" ").toLongOrNull()?.takeIf {
                            proxyAt >= freshnessCutoff && proxyLabel.contains("URLTest OK")
                        },
                        cachedHttpsOk = httpsAt >= freshnessCutoff &&
                            pingPrefs.getString("${id}:https_result", "").orEmpty().startsWith("HTTPS OK"),
                        cachedTcpMillis = pingPrefs.getString(id, "").orEmpty().substringBefore(" ").toLongOrNull()
                            ?.takeIf { !udp && tcpAt >= freshnessCutoff }
                    )
                }
                val byIdentity = all.associateBy { it.identity }
                // Validate a small diverse shortlist on the current physical network. Unlike
                // the saved ping cache, these results cannot be biased by the previous selection.
                val fresh = linkedMapOf<String, Long?>()
                val probeLimit = if (mode == AutoConnectMode.FAST) 3 else 6
                val probeBudget = if (mode == AutoConnectMode.FAST) 12_000L else 22_000L
                val probeDeadline = minOf(autoDeadline - UNVERIFIED_ATTEMPT_TIMEOUT_MS, SystemClock.elapsedRealtime() + probeBudget)
                val shortlist = autoProbeShortlist(evidence, probeLimit)
                if (!scope.orderedFallback && sameUpstream()) {
                    for ((index, candidate) in shortlist.withIndex()) {
                        if (isCancelled() || !sameUpstream() || SystemClock.elapsedRealtime() >= probeDeadline) break
                        val profile = byIdentity[candidate.identity] ?: continue
                        requireCurrentProviderGroup(profile.identity)
                        val displayTitle = effectiveCandidates[profile.identity]?.title ?: profile.name
                        onProgress("Auto: $networkLabel · прокси-проверка ${index + 1}/${shortlist.size} — $displayTitle")
                        // Reuse the same isolated headless libbox path as the Ping screen.
                        // It must be closed before starting the real VPN service.
                        var runId: Long? = null
                        val result = try {
                            val source = effectiveCandidates[profile.identity]?.sourceUrl?.let(SubscriptionKey::stable)
                            val policy = policyStore.forProfile(profile, source)
                            // A headless outbound test cannot prove a document's full routing policy.
                            // Defer policy-bearing candidates to the existing native TUN proof.
                            if (policy != null) continue
                            val id = VentoProbeSession.start(context, profile)
                            runId = id
                            if (isCancelled()) null
                            else VentoProbeSession.test(id, url = "https://www.gstatic.com/generate_204", timeoutMillis = 2_500)
                        } catch (error: Throwable) {
                            log("URLTest не выполнен: ${error.javaClass.simpleName}")
                            null
                        } finally {
                            runId?.let { VentoProbeSession.stop(it) }
                        }
                        if (isCancelled()) break
                        if (result != null) {
                            val latency = result.delayMillis.takeIf { result.error.isBlank() && it > 0L }
                            fresh[candidate.identity] = latency
                            // Persist a normal Ping-screen result, never a successful TCP-only guess.
                            pingPrefs.edit()
                                .putString("${candidate.identity}:outbound_probe_result",
                                    if (latency != null) "$latency мс · URLTest OK" else "Нет ответа · URLTest")
                                .putLong("${candidate.identity}:outbound_probe_checked_at", System.currentTimeMillis())
                                .apply()
                            // FAST chooses the first currently verified viable proxy, not the
                            // mathematically fastest. FASTEST continues its whole shortlist.
                            if (shouldFinishAutoProbeSearch(mode == AutoConnectMode.FAST, latency)) {
                                log("CONNECT_TIMING stage=auto_first_verified_proxy mode=$mode checks=${index + 1}")
                                break
                            }
                        }
                    }
                }
                if (isCancelled()) {
                    if (switchedFromActive) log("AUTO отменён после остановки прежнего соединения")
                    finish(false, "Автоподключение отменено.")
                    return@Thread
                }
                if (!sameUpstream()) {
                    finish(false, "Сеть изменилась во время AUTO. Нажмите AUTO снова для новой сети.")
                    return@Thread
                }
                // Never truncate the profile pool by a fixed server count. The time budget
                // still bounds the search; stop once a real connection succeeds.
                val ranked = if (scope.orderedFallback) all
                    else autoAttemptOrder(evidence, fresh).mapNotNull(byIdentity::get)

                log("AUTO: кандидатов=${all.size}; TCP-ответили=${tcpLatencies.size}; свежих прокси-проверок=${fresh.size}; успешных=${fresh.values.count { it != null }}; к подключению=${ranked.size}")

                var winner: VpnProfile? = null
                var lastFailure = "Подключение не удалось"
                var budgetExpired = false
                var networkChanged = false
                for ((index, profile) in ranked.withIndex()) {
                    if (isCancelled()) break
                    if (!sameUpstream()) {
                        networkChanged = true
                        break
                    }
                    val remainingBudget = autoDeadline - SystemClock.elapsedRealtime()
                    if (remainingBudget <= 0L) {
                        budgetExpired = true
                        lastFailure = "Истёк общий лимит быстрого AUTO"
                        break
                    }
                    requireCurrentProviderGroup(profile.identity)
                    val ping = pingPrefs.getString(profile.identity, "").orEmpty()
                    val displayTitle = effectiveCandidates[profile.identity]?.title ?: profile.name
                    onProgress("Auto: $networkLabel · подключаю ${index + 1}/${ranked.size} — $displayTitle" +
                        if (ping.isNotBlank()) " · $ping" else "")
                    log("Попытка ${index + 1}/${ranked.size}: ${profile.name}, savedPing=$ping")
                    if (isCancelled()) break
                    // The service resolves the explicit token-bound candidate. Never
                    // change the user's persisted selection during a probe or failed start.
                    // Ignore a terminal state left by the previous candidate. The service
                    // publishes a fresh status timestamp when it accepts this start request.
                    val statusUpdatedAtBeforeStart = statusPrefs.getLong(VentoVpnService.KEY_UPDATED_AT, 0L)
                    if (isCancelled()) break
                    ownsAttempt = true
                    context.startService(Intent(context, VentoVpnService::class.java)
                            .setAction(VentoVpnService.ACTION_START)
                            .putExtra(VentoVpnService.EXTRA_AUTO_RUN_ID, lease.id)
                            .putExtra(VentoVpnService.EXTRA_REQUIRE_VERIFIED, true)
                            .putExtra(VentoVpnService.EXTRA_POLICY_SOURCE_KEY, effectiveCandidates[profile.identity]?.sourceUrl?.let(SubscriptionKey::stable).orEmpty())
                            .putExtra(VentoVpnService.EXTRA_EXPECTED_PROFILE_ID, profile.identity)
                            .apply {
                                scope.providerGroup?.let { target ->
                                    putExtra(VentoVpnService.EXTRA_PROVIDER_GROUP_TAG, target.tag)
                                    putExtra(VentoVpnService.EXTRA_PROVIDER_GROUP_FINGERPRINT, target.fingerprint)
                                }
                            }
                            .putExtra(VentoVpnService.EXTRA_START_REQUEST_ELAPSED, SystemClock.elapsedRealtime()))
                    val now = System.currentTimeMillis()
                    val proxyAt = pingPrefs.getLong("${profile.identity}:outbound_probe_checked_at", 0L)
                    val proxyOk = proxyAt >= now - PING_FRESHNESS_MS &&
                        pingPrefs.getString("${profile.identity}:outbound_probe_result", "").orEmpty().contains("URLTest OK")
                    val httpsAt = pingPrefs.getLong("${profile.identity}:https_checked_at", 0L)
                    val httpsOk = httpsAt >= now - PING_FRESHNESS_MS &&
                        pingPrefs.getString("${profile.identity}:https_result", "").orEmpty().startsWith("HTTPS OK")
                    val configuredTimeout = if (proxyOk || httpsOk) VERIFIED_ATTEMPT_TIMEOUT_MS else UNVERIFIED_ATTEMPT_TIMEOUT_MS
                    val attemptTimeout = minOf(configuredTimeout, remainingBudget)
                    log("Таймаут для ${profile.name}: ${attemptTimeout / 1000} с; proxyOk=$proxyOk; httpsOk=$httpsOk; общий лимит=${AUTO_TOTAL_BUDGET_MS / 1000} с")
                    log("CONNECT_TIMING stage=auto_full_tun_request mode=$mode ms=${SystemClock.elapsedRealtime() - autoStarted} attempt=${index + 1}")
                    val result = awaitAttempt(attemptTimeout, statusUpdatedAtBeforeStart, profile.identity, upstream,
                        expectedSourceKey = effectiveCandidates[profile.identity]?.sourceUrl?.let(SubscriptionKey::stable).orEmpty(),
                        expectedPhysical = scanNetwork, expectedGroup = scope.providerGroup)
                    if (SystemClock.elapsedRealtime() >= autoDeadline) budgetExpired = true
                    log("Результат ${profile.name}: $result")
                    if (isCancelled()) {
                        log("Отмена получена во время попытки ${profile.name}; останавливаю туннель")
                        if (!stopAndWait()) lastFailure = "Отмена запрошена, но остановка туннеля не подтверждена"
                        break
                    }
                    if (result == NETWORK_CHANGED_STATUS || !sameUpstream()) {
                        networkChanged = true
                        stopAndWait()
                        break
                    }
                    if (budgetExpired) {
                        lastFailure = "Общий лимит быстрого AUTO исчерпан; результат последней попытки не принимается"
                        log("Общий deadline достигнут; отклоняю результат последней попытки и останавливаю туннель")
                        if (!stopAndWait()) {
                            lastFailure = "$lastFailure; остановка туннеля не подтверждена"
                        }
                        break
                    }
                    if (result == VentoVpnService.STATUS_CONNECTED) {
                        requireCurrentProviderGroup(profile.identity)
                        winner = profile
                        log("CONNECT_TIMING stage=auto_connected mode=$mode ms=${SystemClock.elapsedRealtime() - autoStarted} attempt=${index + 1}")
                        break
                    }
                    lastFailure = statusPrefs.getString(VentoVpnService.KEY_MESSAGE, "Сервер не подключился")
                        ?: "Сервер не подключился"
                    if (!stopAndWait()) {
                        lastFailure = "$lastFailure; остановка предыдущей попытки не подтверждена"
                        break
                    }
                    if (budgetExpired) {
                        lastFailure = "Общий лимит быстрого AUTO исчерпан; $lastFailure"
                        break
                    }
                }

                if (isCancelled() && winner != null) {
                    log("Отмена получена сразу после успешного статуса; закрываю туннель")
                    stopAndWait()
                    winner = null
                }
                if (winner != null && !sameUpstream()) {
                    log("AUTO_NETWORK_CHANGED_BEFORE_PUBLICATION")
                    stopAndWait()
                    finish(false, "Сеть изменилась во время AUTO. Нажмите AUTO снова для новой сети.")
                    return@Thread
                }
                if (winner != null) {
                    val acceptedWinner = checkNotNull(winner)
                    val choice = effectiveCandidates[acceptedWinner.identity]
                    // Publish UI selection only for a still-authorized, verified
                    // winner. If the user browsed elsewhere, leave that choice intact.
                    val retained = autoRuns.withStartAuthority(lease) {
                        synchronized(SubscriptionMutationLock.lock) {
                            val source = choice?.sourceUrl
                            val sourceKey = source?.let(SubscriptionKey::stable).orEmpty()
                            val active = statusPrefs.all
                            if (autoAcceptedState(active, acceptedWinner.identity, sourceKey, scope.providerGroup,
                                    allowUnverified = false) != VentoVpnService.STATUS_CONNECTED) false
                            else {
                                requireCurrentProviderGroup(acceptedWinner.identity)
                                val preferences = context.getSharedPreferences("vento_subscriptions", Context.MODE_PRIVATE)
                                if (source != null && (!preferences.getStringSet("urls", emptySet()).orEmpty().any { SubscriptionKey.stable(it) == sourceKey } ||
                                    acceptedWinner.identity !in preferences.getStringSet("profiles_$sourceKey", emptySet()).orEmpty())) false
                                else {
                                    if (store.selected()?.identity == initialBrowseId &&
                                        policyStore.selectedSourceKey().orEmpty() == initialBrowseSource) {
                                        store.select(acceptedWinner)
                                        val editor = preferences.edit()
                                        if (source != null) editor.putString("home_last_selected_subscription", source)
                                            .putString("selected_profile_${SubscriptionKey.key(preferences, source)}", acceptedWinner.identity)
                                        else editor.remove("home_last_selected_subscription")
                                        val title = choice?.title
                                        if (!title.isNullOrBlank()) editor.putString("home_auto_title_id", acceptedWinner.identity)
                                            .putString("home_auto_title", title)
                                        else editor.remove("home_auto_title_id").remove("home_auto_title")
                                        editor.apply()
                                    }
                                    true
                                }
                            }
                        }
                    }
                    if (retained) finish(true, "Авто подключил сервер: ${choice?.title ?: acceptedWinner.name}.", choice)
                    else {
                        stopAndWait()
                        finish(false, "Запрос AUTO или исходная подписка изменились. Подключение отменено.")
                    }
                } else {
                    if (statusPrefs.getString(VentoVpnService.KEY_STATE, VentoVpnService.STATUS_DISCONNECTED)
                        !in setOf(VentoVpnService.STATUS_DISCONNECTED, VentoVpnService.STATUS_FAILED)) {
                        stopAndWait()
                    }
                    // Rollback uses the previously accepted engine identity/source,
                    // not the current browsing selection. No UI mutation is needed.
                    // A change can arrive during failed-candidate teardown, after
                    // awaitAttempt already returned FAILED. Keep that reason in
                    // the terminal result instead of misreporting a dead server.
                    if (switchedFromActive && original != null && !isCancelled() && !networkChanged &&
                        !sameUpstream()) networkChanged = true
                    if (switchedFromActive && original != null && !isCancelled() && !networkChanged &&
                        statusPrefs.getString(VentoVpnService.KEY_STATE, VentoVpnService.STATUS_DISCONNECTED) == VentoVpnService.STATUS_DISCONNECTED) {
                        // Never downgrade the previous logical provider row into an
                        // ordinary leaf, including when a refresh changed its declaration.
                        if (originalGroup != null && !providerAutoGroupCurrent(context,
                                originalSourceKey, originalGroup, original?.identity)) {
                            finish(false, "AUTO не нашёл рабочий сервер. Исходная группа изменилась; восстановление отменено.")
                            return@Thread
                        }
                        if (!originalManualCurrent()) {
                            finish(false, "AUTO не нашёл рабочий сервер. Исходная группа выбора изменилась; восстановление отменено.")
                            return@Thread
                        }
                        onProgress("Auto: рабочий сервер не найден, восстанавливаю прежний…")
                        if (isCancelled()) {
                            finish(false, "Автоподключение отменено.")
                            return@Thread
                        }
                        val stamp = statusPrefs.getLong(VentoVpnService.KEY_UPDATED_AT, 0L)
                        val originalWasVerified = initialState == VentoVpnService.STATUS_CONNECTED
                        context.startService(Intent(context, VentoVpnService::class.java)
                            .setAction(VentoVpnService.ACTION_START)
                            .putExtra(VentoVpnService.EXTRA_AUTO_RUN_ID, lease.id)
                            .putExtra(VentoVpnService.EXTRA_REQUIRE_VERIFIED, originalWasVerified)
                            .putExtra(VentoVpnService.EXTRA_POLICY_SOURCE_KEY, originalSourceKey)
                            .putExtra(VentoVpnService.EXTRA_EXPECTED_PROFILE_ID, original?.identity)
                            .apply {
                                originalManual?.let { putExtra(VentoVpnService.EXTRA_MANUAL_SELECTOR, it) }
                                originalGroup?.let { target ->
                                    putExtra(VentoVpnService.EXTRA_PROVIDER_GROUP_TAG, target.tag)
                                    putExtra(VentoVpnService.EXTRA_PROVIDER_GROUP_FINGERPRINT, target.fingerprint)
                                }
                            }
                            .putExtra(VentoVpnService.EXTRA_START_REQUEST_ELAPSED, SystemClock.elapsedRealtime()))
                        val rollback = awaitAttempt(UNVERIFIED_ATTEMPT_TIMEOUT_MS, stamp, original?.identity, upstream,
                            allowUnverified = !originalWasVerified, expectedSourceKey = originalSourceKey,
                            expectedPhysical = scanNetwork, expectedGroup = originalGroup, expectedManual = originalManual)
                        var restoredState: String? = null
                        val retainedRollback = rollback in setOf(VentoVpnService.STATUS_CONNECTED, VentoVpnService.STATUS_TUN_READY) &&
                            !isCancelled() && sameUpstream() && autoRuns.withStartAuthority(lease) {
                            synchronized(SubscriptionMutationLock.lock) {
                                restoredState = autoAcceptedState(statusPrefs.all, original.identity, originalSourceKey, originalGroup,
                                    allowUnverified = !originalWasVerified, expectedManual = originalManual)
                                restoredState != null && originalManualCurrent() &&
                                    (originalGroup == null || providerAutoGroupCurrent(context, originalSourceKey,
                                        originalGroup, original.identity))
                            }
                        }
                        if (retainedRollback && !isCancelled() && sameUpstream()) {
                            finish(false, if (restoredState == VentoVpnService.STATUS_CONNECTED)
                                "AUTO не нашёл рабочий сервер. Прежнее соединение восстановлено."
                            else "AUTO не нашёл рабочий сервер. Прежний туннель восстановлен, HTTPS не проверен.",
                            restoredConnection = true)
                            return@Thread
                        }
                        if (rollback == NETWORK_CHANGED_STATUS || !sameUpstream()) networkChanged = true
                        stopAndWait()
                    }
                    finish(false, if (isCancelled()) "Автоподключение отменено."
                        else if (networkChanged) "Сеть изменилась во время AUTO. Нажмите AUTO снова для новой сети."
                        else if (budgetExpired) "Быстрый AUTO завершил поиск за ${AUTO_TOTAL_BUDGET_MS / 60_000} мин. Рабочий сервер не найден. Последняя ошибка: $lastFailure"
                        else if (scope.orderedFallback) "Не удалось подключиться к резервным серверам по порядку провайдера. Последняя ошибка: $lastFailure"
                        else "Не удалось подключиться к лучшим серверам по сохранённым результатам Ping. Последняя ошибка: $lastFailure")
                }
            } catch (error: Throwable) {
                log("Исключение: ${error.javaClass.simpleName}: ${error.message ?: "без сообщения"}")
                if (ownsAttempt || switchedFromActive) runCatching { stopAndWait() }
                finish(false, "Ошибка Auto: ${error.message ?: error.javaClass.simpleName}")
            }
          } catch (error: Throwable) {
            // Errors before the inner lifecycle try must also release the lease.
            finish(false, "Ошибка Auto: ${error.javaClass.simpleName}")
          } finally {
            if (!autoRuns.release(lease, terminalMessage, successRequiresCleanup = finishedWithSuccess)) {
                runCatching { stopAndWait() }
                autoRuns.release(lease, "Автоподключение отменено.")
            }
          }
        }, "Vento-auto-connect").start()
    }

    private fun scanTcpCandidates(
        profiles: List<VpnProfile>,
        network: android.net.Network,
        sameUpstream: () -> Boolean
    ): Map<String, Long> {
        if (profiles.isEmpty()) return emptyMap()
        val fast = mode == AutoConnectMode.FAST
        val scanOrder = if (fast) {
            spreadAutoTcpCandidates(profiles, TCP_SCAN_WORKERS, (SystemClock.elapsedRealtime() % profiles.size).toInt())
        } else profiles
        val budget = if (fast) FAST_TCP_SCAN_BUDGET_MS else TCP_SCAN_TOTAL_TIMEOUT_MS
        val activeSockets = mutableSetOf<java.net.Socket>()
        val socketLock = Any()
        val closed = AtomicBoolean(false)
        val networkLock = Any()
        var nextNetworkCheck = 0L
        var networkRetired = false
        fun retired(): Boolean {
            if (isCancelled() || closed.get()) return true
            return synchronized(networkLock) {
                val now = SystemClock.elapsedRealtime()
                if (!networkRetired && now >= nextNetworkCheck) {
                    networkRetired = !sameUpstream()
                    nextNetworkCheck = now + 100L
                }
                networkRetired
            }
        }
        val dns = androidAutoScanDns(network)
        val reachable = try {
            collectAutoTcpEvidence(scanOrder, TCP_SCAN_WORKERS, budget, ::retired) { profile, expired ->
                try {
                    if (expired() || !sameUpstream()) return@collectAutoTcpEvidence null
                    val address = dns.resolve(profile.server, expired).firstOrNull()
                        ?: return@collectAutoTcpEvidence null
                    if (expired()) return@collectAutoTcpEvidence null
                    val socket = network.socketFactory.createSocket()
                    val registered = synchronized(socketLock) {
                        if (expired()) false else activeSockets.add(socket)
                    }
                    if (!registered) {
                        socket.close()
                        return@collectAutoTcpEvidence null
                    }
                    try {
                        if (expired() || !sameUpstream()) return@collectAutoTcpEvidence null
                        socket.tcpNoDelay = true
                        val started = SystemClock.elapsedRealtime()
                        socket.connect(java.net.InetSocketAddress(address, profile.port), TCP_CONNECT_TIMEOUT_MS)
                        (profile.identity to (SystemClock.elapsedRealtime() - started).coerceAtLeast(1L))
                    } finally {
                        synchronized(socketLock) { activeSockets.remove(socket) }
                        runCatching { socket.close() }
                    }
                } catch (_: Exception) { null }
            }.toMap()
        } finally {
            closed.set(true)
            val active = synchronized(socketLock) { activeSockets.toList().also { activeSockets.clear() } }
            active.forEach { runCatching { it.close() } }
            dns.close()
        }
        if (!sameUpstream()) return emptyMap()
        log("TCP pre-scan completed: ${reachable.size}/${profiles.size} reachable")
        return reachable
    }

    // Distinguish an actual upstream replacement from a transient visibility
    // gap during VPN handover. This is diagnostic only: a mismatch still
    // retires the attempt immediately, even when the network is restored later.
    private fun matchesAutoPhysicalNetwork(
        expected: android.net.Network?, expectedUpstream: AutoUpstream, stage: String
    ): Boolean {
        val current = AndroidDefaultNetworkMonitor.findPhysicalNetwork(context)
        val currentUpstream = AndroidDefaultNetworkMonitor.autoUpstream(context, current)
        val matches = (expected == null || current == expected) && currentUpstream == expectedUpstream
        if (!matches) {
            // Avoid recording IPs, Wi-Fi names, subscriber IDs or source details.
            val cm = context.getSystemService(android.net.ConnectivityManager::class.java)
            val active = runCatching { cm.activeNetwork }.getOrNull()
            val monitored = AndroidDefaultNetworkMonitor.defaultNetwork
            fun id(network: android.net.Network?) = network?.networkHandle?.toString() ?: "none"
            log("AUTO_PHYSICAL_MISMATCH stage=$stage expected=${id(expected)}/$expectedUpstream " +
                "observed=${id(current)}/$currentUpstream active=${id(active)} monitor=${id(monitored)}")
        }
        return matches
    }

    private fun awaitAttempt(timeoutMillis: Long, statusUpdatedAtBeforeStart: Long, expectedIdentity: String?,
                             expectedUpstream: AutoUpstream? = null, allowUnverified: Boolean = false, expectedSourceKey: String,
                             expectedPhysical: android.net.Network? = null,
                             expectedGroup: ProviderAutoGroupTarget? = null, expectedManual: String? = null): String {
        val deadline = SystemClock.elapsedRealtime() + timeoutMillis
        var nextNetworkCheck = 0L
        while (SystemClock.elapsedRealtime() < deadline) {
            if (isCancelled()) return VentoVpnService.STATUS_FAILED
            val now = SystemClock.elapsedRealtime()
            if (expectedUpstream != null && now >= nextNetworkCheck) {
                if (!matchesAutoPhysicalNetwork(expectedPhysical, expectedUpstream, "attempt")) return NETWORK_CHANGED_STATUS
                nextNetworkCheck = now + 1000L
            }
            // SharedPreferences applies a whole editor atomically; use one snapshot
            // so freshness, state and accepted identity cannot mix publications.
            val snapshot = statusPrefs.all
            val statusUpdatedAt = snapshot[VentoVpnService.KEY_UPDATED_AT] as? Long ?: 0L
            if (statusUpdatedAt > statusUpdatedAtBeforeStart) {
                if (snapshot[VentoVpnService.KEY_STATE] == VentoVpnService.STATUS_FAILED)
                    return VentoVpnService.STATUS_FAILED
                autoAcceptedState(snapshot, expectedIdentity, expectedSourceKey, expectedGroup, allowUnverified, expectedManual)
                    ?.let { return it }
            }
            SystemClock.sleep(POLL_MS)
        }
        log("Таймаут подключения: сервер не завершил проверку за ${timeoutMillis / 1000} с")
        return VentoVpnService.STATUS_FAILED
    }

    private fun stopAndWait(protectedTransition: Boolean = false): Boolean {
        if (!autoRuns.mayStop(lease.id)) return false
        if (protectedTransition && TransitionProtection.blocksTransition(context)) return false
        context.startService(Intent(context, VentoVpnService::class.java).setAction(VentoVpnService.ACTION_STOP)
            .putExtra(VentoVpnService.EXTRA_AUTO_RUN_ID, lease.id)
            .putExtra(VentoVpnService.EXTRA_PROTECTED_TRANSITION, protectedTransition)
            .putExtra(VentoVpnService.EXTRA_KEEP_HANDOVER, true))
        val deadline = SystemClock.elapsedRealtime() + STOP_TIMEOUT_MS
        while (SystemClock.elapsedRealtime() < deadline) {
            if (!autoRuns.mayStop(lease.id)) return false
            val state = statusPrefs.getString(VentoVpnService.KEY_STATE, VentoVpnService.STATUS_DISCONNECTED)
            if (state == VentoVpnService.STATUS_DISCONNECTED) return true
            SystemClock.sleep(POLL_MS)
        }
        return false
    }

    private fun finish(success: Boolean, message: String, winnerChoice: AutoCandidateChoice? = null,
                       restoredConnection: Boolean = false) {
        if (finished) return
        finished = true
        val cancelled = isCancelled()
        val accepted = success && !cancelled
        // Rollback is a failed AUTO selection but retains a live owned tunnel;
        // it must share the same late-cancellation cleanup as a new winner.
        val retainedConnection = success || restoredConnection
        finishedWithSuccess = retainedConnection && !cancelled
        if (retainedConnection && cancelled && autoRuns.mayStop(lease.id)) runCatching { stopAndWait() }
        terminalMessage = if (retainedConnection && cancelled) "Автоподключение отменено." else message
        if (protectedAuto) TransitionProtection.endHandover(context, TransitionProtection.AUTO)
        log("Завершение success=$accepted: $terminalMessage")
        val stillAccepted = accepted && autoRuns.mayStart(lease.id)
        onFinished(stillAccepted, terminalMessage, winnerChoice.takeIf { stillAccepted })
    }

    companion object {
        private const val NETWORK_CHANGED_STATUS = "auto_network_changed"
        // Bound sequential full-tunnel attempts by time, not by server count.
        private const val AUTO_TOTAL_BUDGET_MS = 180_000L
        private const val PING_FRESHNESS_MS = 15L * 60L * 1000L
        private const val TCP_SCAN_WORKERS = 32
        private const val TCP_CONNECT_TIMEOUT_MS = 850
        private const val TCP_SCAN_TOTAL_TIMEOUT_MS = 10_000L
        private const val FAST_TCP_SCAN_BUDGET_MS = 2_500L
        private const val UNVERIFIED_ATTEMPT_TIMEOUT_MS = 30_000L
        private const val VERIFIED_ATTEMPT_TIMEOUT_MS = 40_000L
        private const val STOP_TIMEOUT_MS = 4_000L
        private const val POLL_MS = 300L

        fun start(
            context: Context,
            cancelled: AtomicBoolean = AtomicBoolean(false),
            mode: AutoConnectMode = AutoConnectMode.FAST,
            scope: AutoCandidateScope,
            switchFromActive: Boolean = false,
            onProgress: (String) -> Unit,
            onFinished: (Boolean, String, AutoCandidateChoice?) -> Unit
        ): AtomicBoolean {
            val lease = autoRuns.acquire(cancelled, scoped = scope.subscriptionUrl != null)
            if (lease == null) {
                onFinished(false, "AUTO уже выполняется или отменён.", null)
                return AtomicBoolean(true)
            }
            try {
                AutoConnectCoordinator(context.applicationContext, lease, mode, scope, switchFromActive, onProgress, onFinished).run()
            } catch (error: Throwable) {
                autoRuns.release(lease, "Не удалось запустить AUTO")
                throw error
            }
            return cancelled
        }
    }
}

/** Evaluate one atomic service status publication, never a mixture of preferences. */
internal fun autoAcceptedState(
    snapshot: Map<String, *>, expectedIdentity: String?, expectedSource: String,
    expectedGroup: ProviderAutoGroupTarget?, allowUnverified: Boolean, expectedManual: String? = null
): String? {
    val state = snapshot[VentoVpnService.KEY_STATE] as? String ?: return null
    if (state != VentoVpnService.STATUS_CONNECTED &&
        !(allowUnverified && state == VentoVpnService.STATUS_TUN_READY)) return null
    if (expectedIdentity.isNullOrEmpty() ||
        snapshot[VentoVpnService.KEY_DESIRED] != true ||
        snapshot[VentoVpnService.KEY_ACTIVE_PROBE_SESSION_ID] != null ||
        snapshot[VentoVpnService.KEY_ACTIVE_PROFILE_ID] != expectedIdentity ||
        snapshot[VentoVpnService.KEY_ACTIVE_SOURCE_KEY] != expectedSource ||
        snapshot[VentoVpnService.KEY_DESIRED_PROFILE_ID] != expectedIdentity ||
        snapshot[VentoVpnService.KEY_DESIRED_SOURCE_KEY] != expectedSource ||
        snapshot[VentoVpnService.KEY_DESIRED_GROUP_TAG] != expectedGroup?.tag ||
        snapshot[VentoVpnService.KEY_DESIRED_GROUP_FINGERPRINT] != expectedGroup?.fingerprint ||
        (expectedGroup != null && expectedManual != null) ||
        snapshot[VentoVpnService.KEY_ACTIVE_MANUAL_SELECTOR] != expectedManual ||
        snapshot[VentoVpnService.KEY_DESIRED_MANUAL_SELECTOR] != expectedManual) return null
    return state
}

