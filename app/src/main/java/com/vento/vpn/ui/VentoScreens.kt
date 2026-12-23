package com.vento.vpn.ui

import com.vento.vpn.platform.AutoConnectMode
import com.vento.vpn.platform.isUdpAutoProtocol
import com.vento.vpn.platform.TunTrafficStats
import com.vento.vpn.platform.VentoVpnService
import com.vento.vpn.platform.VentoProbeSession
import com.vento.vpn.platform.AndroidDefaultNetworkMonitor
import java.net.InetSocketAddress

import com.vento.vpn.core.routing.AppRoutingStore

import com.vento.vpn.core.routing.AppRoutingSettings

import com.vento.vpn.core.routing.AppRoutingMode
import com.vento.vpn.core.routing.CidrRouting

import kotlinx.coroutines.delay
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.launch
import kotlinx.coroutines.ensureActive

import androidx.compose.runtime.LaunchedEffect

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.os.Build

import android.content.Context
import android.content.ContextWrapper

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import android.widget.Toast
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.produceState
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.saveable.rememberSaveableStateHolder
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.platform.LocalContext
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import com.vento.vpn.core.profile.VlessProfile
import com.vento.vpn.BuildConfig
import com.vento.vpn.core.diagnostics.DiagnosticsStore
import com.vento.vpn.core.diagnostics.UiFrameSampler
import com.vento.vpn.core.profile.VlessProfileStore
import com.vento.vpn.core.profile.VpnProfileStore
import com.vento.vpn.core.profile.VpnProfile
import com.vento.vpn.core.profile.encodeSubscriptionProfileNames
import com.vento.vpn.core.profile.matchesAnyStoredIdentity
import com.vento.vpn.core.profile.matchesStoredIdentity
import com.vento.vpn.core.profile.profilesForSubscription
import com.vento.vpn.core.profile.ServerBrowserSource
import com.vento.vpn.core.profile.ServerBrowserEntry
import com.vento.vpn.core.profile.serverBrowserEntries
import com.vento.vpn.core.profile.filterServerBrowserEntries
import com.vento.vpn.core.profile.resolveExpandedSubscription
import com.vento.vpn.core.profile.subscriptionListPresentation
import com.vento.vpn.core.profile.logicalSubscriptionRows
import com.vento.vpn.core.profile.orderNetworkRows
import com.vento.vpn.core.profile.SubscriptionServerRow
import com.vento.vpn.core.profile.filterSubscriptionPresentation
import com.vento.vpn.core.profile.isHeader
import com.vento.vpn.core.profile.isAutomatic
import com.vento.vpn.core.profile.primaryMember
import com.vento.vpn.core.profile.selectableSubscriptionProfiles
import com.vento.vpn.core.profile.AutoCandidateScope
import com.vento.vpn.core.profile.openedHomeAutoScope
import com.vento.vpn.core.profile.subscriptionAutoScope
import com.vento.vpn.core.profile.SUBSCRIPTION_PRESENTATION_SCHEMA
import com.vento.vpn.core.profile.withDisplayName
import com.vento.vpn.core.profile.providerSortMode
import com.vento.vpn.core.profile.profilesByPing
import com.vento.vpn.core.profile.profilesToRemoveAfterSubscriptionRefresh
import com.vento.vpn.core.profile.VlessVpnProfile
import com.vento.vpn.core.profile.VmessProfile
import com.vento.vpn.core.profile.TrojanProfile
import com.vento.vpn.core.profile.ShadowsocksProfile
import com.vento.vpn.core.profile.HysteriaProfile
import com.vento.vpn.core.profile.Hysteria2Profile
import com.vento.vpn.core.profile.TuicProfile
import com.vento.vpn.core.profile.WireGuardProfile
import com.vento.vpn.core.profile.SimpleProxyProfile
import com.vento.vpn.core.profile.VpnSubscriptionParser
import com.vento.vpn.core.profile.SubscriptionImportPipeline
import com.vento.vpn.core.profile.SingBoxConfigImporter
import com.vento.vpn.platform.SubscriptionRequestIdentity
import com.vento.vpn.core.profile.VlessSubscriptionParser
import com.vento.vpn.core.protocol.ProtocolSingBoxConfig
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import org.json.JSONArray
import org.json.JSONObject

private val Panel = Color(0xFF121D31)
private val Muted = Color(0xFF9EABC2)
private val Accent = Color(0xFF9A8CFF)

private tailrec fun Context.findActivity(): Activity? = when (this) {
    is Activity -> this
    is ContextWrapper -> baseContext.findActivity()
    else -> null
}

private fun readProfileImportFile(context: Context, uri: android.net.Uri): String {
    val input = context.contentResolver.openInputStream(uri)
        ?: throw IllegalArgumentException("Не удалось открыть файл")
    val output = java.io.ByteArrayOutputStream()
    input.use { stream ->
        val buffer = ByteArray(8192)
        var total = 0
        while (true) {
            val count = stream.read(buffer)
            if (count < 0) break
            total += count
            require(total <= 10 * 1024 * 1024) { "Файл подписки больше 10 МБ" }
            output.write(buffer, 0, count)
        }
    }
    return output.toString(Charsets.UTF_8.name())
}


@Composable
private fun ScreenColumn(modifier: Modifier = Modifier, content: @Composable ColumnScope.() -> Unit) {
    Column(
        modifier.fillMaxSize().padding(horizontal = 18.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
        content = content
    )
}

@Composable
private fun Header(title: String, subtitle: String) {
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Text(title, style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
        Text(subtitle, style = MaterialTheme.typography.bodyMedium, color = Muted)
    }
}

@Composable
private fun PanelCard(content: @Composable ColumnScope.() -> Unit) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(22.dp),
        colors = CardDefaults.cardColors(containerColor = Panel)
    ) {
        Column(Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(10.dp), content = content)
    }
}


@Composable
private fun EnergyPowerButton(
    connected: Boolean,
    connecting: Boolean,
    stopping: Boolean,
    onClick: () -> Unit
) {
    // The energy button is deliberately static. Idle/connected VPN must not request
    // animation frames continuously, even when the user is not touching the display.
    val coreColor = when {
        connected -> Color(0xFFD8FF55)
        connecting -> Color(0xFFB8E83C)
        else -> Color(0xFF536329)
    }
    val glowColor = when {
        connected -> Color(0xFFBFFF35)
        connecting -> Color(0xFFA8D92F)
        else -> Color(0xFF718A32)
    }
    val buttonBrush = remember(coreColor, connected, connecting) {
        Brush.radialGradient(
            colors = listOf(coreColor, if (connected || connecting) Color(0xFF91B92A) else Color(0xFF26351D))
        )
    }
    val particles = remember {
        List(34) { index ->
            val angle = Math.toRadians(index * (360.0 / 34.0))
            val distance = 0.94f + (index % 3) * 0.045f
            androidx.compose.ui.geometry.Offset(kotlin.math.cos(angle).toFloat() * distance, kotlin.math.sin(angle).toFloat() * distance)
        }
    }

    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        Box(
            modifier = Modifier.size(188.dp),
            contentAlignment = Alignment.Center
        ) {
            Canvas(Modifier.fillMaxSize()) {
                val c = androidx.compose.ui.geometry.Offset(size.width / 2f, size.height / 2f)
                val radius = size.minDimension * 0.43f
                drawCircle(
                    color = glowColor.copy(alpha = if (connected) 0.13f else if (connecting) 0.11f else 0.045f),
                    radius = radius * 1.10f,
                    center = c
                )
                drawArc(
                    color = glowColor.copy(alpha = if (connected || connecting) 0.92f else 0.35f),
                    startAngle = -110f,
                    sweepAngle = 245f,
                    useCenter = false,
                    topLeft = androidx.compose.ui.geometry.Offset(c.x - radius, c.y - radius),
                    size = androidx.compose.ui.geometry.Size(radius * 2f, radius * 2f),
                    style = Stroke(width = 2.4.dp.toPx())
                )
                drawArc(
                    color = Color.White.copy(alpha = 0.45f),
                    startAngle = 35f,
                    sweepAngle = 105f,
                    useCenter = false,
                    topLeft = androidx.compose.ui.geometry.Offset(c.x - radius * 0.91f, c.y - radius * 0.91f),
                    size = androidx.compose.ui.geometry.Size(radius * 1.82f, radius * 1.82f),
                    style = Stroke(width = 1.dp.toPx())
                )
                particles.forEachIndexed { i, point ->
                    val x = c.x + point.x * radius
                    val y = c.y + point.y * radius
                    val alpha = if (connected || connecting) 0.22f + (i % 4) * 0.08f else 0.10f
                    drawCircle(
                        color = (if (i % 4 == 0) Color.White else glowColor).copy(alpha = alpha),
                        radius = if (i % 5 == 0) 2.1.dp.toPx() else 1.1.dp.toPx(),
                        center = androidx.compose.ui.geometry.Offset(x, y)
                    )
                }
            }
            Box(
                modifier = Modifier
                    .size(140.dp)
                    .background(
                        brush = buttonBrush,
                        shape = CircleShape
                    )
                    .clickable(enabled = !stopping, onClick = onClick),
                contentAlignment = Alignment.Center
            ) {
                Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(3.dp)) {
                    Icon(
                        Icons.Default.PowerSettingsNew,
                        contentDescription = if (connected || connecting) "Отключить VPN" else "Подключить VPN",
                        tint = Color(0xFF101609),
                        modifier = Modifier.size(50.dp)
                    )
                    Text(
                        when {
                            stopping -> "Stopping"
                            connecting -> "ОТМЕНА"
                            connected -> "Disconnect"
                            else -> "Connect"
                        },
                        color = Color(0xFF263314),
                        fontSize = 10.sp,
                        fontWeight = FontWeight.Bold
                    )
                }
            }
        }
        Text(
            when {
                stopping -> "Отключаем VPN…"
                connecting -> "Нажмите, чтобы отменить подключение"
                connected -> "VPN подключён · нажмите для отключения"
                else -> "Нажмите для подключения"
            },
            color = Color(0xFFC5C9E6),
            style = MaterialTheme.typography.bodySmall
        )
    }
}

@Composable
private fun AddActionRow(
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    title: String,
    subtitle: String,
    onClick: () -> Unit
) {
    Row(
        Modifier.fillMaxWidth()
            .padding(horizontal = 6.dp, vertical = 3.dp)
            .background(Color(0xFF182541), RoundedCornerShape(13.dp))
            .clickable(onClick = onClick)
            .padding(horizontal = 10.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(9.dp)
    ) {
        Box(
            Modifier.size(34.dp).background(Color(0xFF292452), RoundedCornerShape(10.dp)),
            contentAlignment = Alignment.Center
        ) {
            Icon(icon, contentDescription = null, tint = Accent, modifier = Modifier.size(18.dp))
        }
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(1.dp)) {
            Text(title, color = Color.White, fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
            Text(subtitle, color = Muted, fontSize = 10.sp, maxLines = 1)
        }
        Icon(Icons.Default.ChevronRight, contentDescription = null, tint = Accent, modifier = Modifier.size(18.dp))
    }
}

@Composable
fun HomeDashboard(
    modifier: Modifier,
    refreshFromImport: Int,
    selectionRevision: Int,
    homeVisible: Boolean,
    vpnState: String,
    vpnMessage: String,
    onToggleVpn: () -> Unit,
    onAutoConnect: (AutoConnectMode, AutoCandidateScope) -> Unit,
    autoConnectRunning: Boolean,
    onOpenServers: () -> Unit,
    onOpenProfiles: (String) -> Unit,
    onOpenPing: () -> Unit,
    onOpenSettings: () -> Unit,
    onSelectServer: (VpnProfile) -> Unit,
    onSubscriptionScopeChanged: () -> Unit
) {
    val context = LocalContext.current
    val store = remember { VpnProfileStore(context) }
    var profiles by remember { mutableStateOf(emptyList<VpnProfile>()) }
    var homeProfilesLoaded by remember { mutableStateOf(false) }
    var selectedKey by remember { mutableStateOf<String?>(null) }
    var refreshProfilesRequest by remember { mutableStateOf(0) }
    var addActionsExpanded by remember { mutableStateOf(false) }
    var showSubscriptionLinkDialog by remember { mutableStateOf(false) }
    var subscriptionLinkInput by remember { mutableStateOf("") }
    var subscriptionImportLoading by remember { mutableStateOf(false) }
    var subscriptionImportMessage by remember { mutableStateOf<String?>(null) }
    val homeClipboard = LocalClipboardManager.current
    val homeQrScanLauncher = rememberLauncherForActivityResult(ScanContract()) { result ->
        val value = result.contents?.trim().orEmpty()
        if (value.isNotEmpty()) {
            subscriptionLinkInput = value
            subscriptionImportMessage = null
            showSubscriptionLinkDialog = true
        } else if (result.contents == null) {
            Toast.makeText(context, "Сканирование QR отменено", Toast.LENGTH_SHORT).show()
        } else {
            Toast.makeText(context, "В QR-коде нет текста или ссылки", Toast.LENGTH_LONG).show()
        }
    }
    val homeFileImportLauncher = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            Thread({
                val result = runCatching { readProfileImportFile(context, uri) }
                Handler(Looper.getMainLooper()).post {
                    result.onSuccess { content ->
                        if (content.isNotBlank()) {
                            subscriptionLinkInput = content
                            subscriptionImportMessage = null
                            showSubscriptionLinkDialog = true
                        } else {
                            Toast.makeText(context, "Файл пуст", Toast.LENGTH_LONG).show()
                        }
                    }.onFailure { error ->
                        Toast.makeText(context, error.message ?: "Не удалось прочитать файл", Toast.LENGTH_LONG).show()
                    }
                }
            }, "Vento-home-import-file").apply { isDaemon = true }.start()
        }
    }
    val subscriptionPrefs = remember { context.getSharedPreferences("vento_subscriptions", Context.MODE_PRIVATE) }
    // Serialize subscription selections so rapid card switches cannot race store.select().
    val subscriptionSelectionExecutor = remember {
        Executors.newSingleThreadExecutor { runnable ->
            Thread(runnable, "Vento-subscription-selection").apply { isDaemon = true }
        }
    }
    DisposableEffect(subscriptionSelectionExecutor) {
        onDispose { subscriptionSelectionExecutor.shutdownNow() }
    }
    var subscriptionUrls by remember {
        mutableStateOf(subscriptionPrefs.getStringSet("urls", emptySet()).orEmpty().toList().sorted())
    }
    var expandedHomeSubscription by rememberSaveable { mutableStateOf<String?>(null) }
    LaunchedEffect(homeVisible, expandedHomeSubscription) {
        if (homeVisible) UiFrameSampler.markScreen(if (expandedHomeSubscription == null) "HOME_CLOSED" else "HOME_OPEN")
    }
    var homeSubscriptionSearch by remember { mutableStateOf<Map<String, String>>(emptyMap()) }
    var homeSubscriptionSearchOpen by remember { mutableStateOf<Set<String>>(emptySet()) }
    var homeSubscriptionSort by remember { mutableStateOf<Map<String, Int>>(emptyMap()) }
    var flatHomeUrls by remember { mutableStateOf<Set<String>>(emptySet()) }
    var subscriptionDetailsOpen by remember { mutableStateOf<Set<String>>(emptySet()) }
    var standaloneExpanded by rememberSaveable { mutableStateOf(true) }
    fun setExpandedSubscription(url: String?, cancelAuto: Boolean = true) {
        if (expandedHomeSubscription == url) return
        expandedHomeSubscription = url
        subscriptionPrefs.edit().putString("home_expanded_subscription", url)
            .putBoolean("home_all_subscriptions_collapsed", url == null).apply()
        if (cancelAuto) onSubscriptionScopeChanged()
    }
    var editingSubscriptionUrl by remember { mutableStateOf<String?>(null) }
    var editingSubscriptionTitle by remember { mutableStateOf("") }
    var subscriptionMenuFor by remember { mutableStateOf<String?>(null) }
    var homePendingDeleteSubscription by remember { mutableStateOf<String?>(null) }
    var clientDialogUrl by remember { mutableStateOf<String?>(null) }
    var subscriptionDiagnosticsUrl by remember { mutableStateOf<String?>(null) }
    var subscriptionAutoSettingsUrl by remember { mutableStateOf<String?>(null) }
    val subscriptionUiScope = rememberCoroutineScope()
    var refreshingSubscriptionUrls by remember { mutableStateOf<Set<String>>(emptySet()) }
    var subscriptionSettingsRevision by remember { mutableStateOf(0) }
    var httpGetTestingFor by remember { mutableStateOf<String?>(null) }
    // Background WorkManager refreshes update SharedPreferences without a Home callback.
    // Observe only source membership/profile-id changes so Home reloads immediately,
    // including while it stays composed behind another tab.
    DisposableEffect(subscriptionPrefs) {
        val handler = Handler(Looper.getMainLooper())
        val pendingReload = Runnable { refreshProfilesRequest++ }
        val listener = android.content.SharedPreferences.OnSharedPreferenceChangeListener { _, key ->
            if (key == "urls" || key == null ||
                key.startsWith("profiles_") || key.startsWith("profile_names_") ||
                key.startsWith("provider_order_") || key.startsWith("provider_sort_") || key.startsWith("groups_") || key.startsWith("client_counts_") ||
                key.startsWith("updated_") || key.startsWith("upload_") || key.startsWith("download_") ||
                key.startsWith("total_") || key.startsWith("expire_") || key.startsWith("title_") ||
                key.startsWith("description_") || key.startsWith("device_limit_message_")
            ) {
                handler.removeCallbacks(pendingReload)
                handler.postDelayed(pendingReload, 120L)
            }
        }
        subscriptionPrefs.registerOnSharedPreferenceChangeListener(listener)
        onDispose {
            handler.removeCallbacks(pendingReload)
            subscriptionPrefs.unregisterOnSharedPreferenceChangeListener(listener)
        }
    }
    LaunchedEffect(Unit) {
        val initial = withContext(Dispatchers.IO) {
            store.migrateSubscriptionReferences(subscriptionPrefs)
            store.profiles() to store.selected()?.identity
        }
        profiles = initial.first
        selectedKey = initial.second
        homeProfilesLoaded = true
        subscriptionUrls = subscriptionPrefs.getStringSet("urls", emptySet()).orEmpty().toList().sorted()
        val initialProfile = initial.second?.let { id -> initial.first.firstOrNull { it.identity == id } }
        val initialProfileIdentities = initial.first.mapTo(mutableSetOf()) { it.identity }
        fun isInitialProfileIn(url: String): Boolean {
            val ids = subscriptionPrefs.getStringSet("profiles_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)}", emptySet()).orEmpty()
            return initialProfile?.matchesAnyStoredIdentity(ids, initialProfileIdentities) == true
        }
        val selectedSubscription = subscriptionUrls.firstOrNull(::isInitialProfileIn)
        val savedExpandedSubscription = subscriptionPrefs.getString("home_expanded_subscription", null)
            ?.takeIf { it in subscriptionUrls }
        // Keep the subscription from which the current server was last selected.
        // A profile may exist in several sources, so first-match lookup is not reliable.
        val lastSelectedSubscription = subscriptionPrefs.getString("home_last_selected_subscription", null)
            ?.takeIf { url -> url in subscriptionUrls && isInitialProfileIn(url) }
        expandedHomeSubscription = resolveExpandedSubscription(
            subscriptionUrls, savedExpandedSubscription, lastSelectedSubscription ?: selectedSubscription,
            subscriptionPrefs.getBoolean("home_all_subscriptions_collapsed", false)
        )
        withContext(Dispatchers.IO) { com.vento.vpn.platform.SubscriptionAutoRefresh.syncAll(context.applicationContext) }
    }
    LaunchedEffect(selectionRevision) {
        if (selectionRevision > 0) {
            selectedKey = withContext(Dispatchers.IO) { store.selected()?.identity }
            val savedExpanded = subscriptionPrefs.getString("home_expanded_subscription", null)
            expandedHomeSubscription = resolveExpandedSubscription(
                subscriptionUrls, savedExpanded, subscriptionPrefs.getString("home_last_selected_subscription", null),
                subscriptionPrefs.getBoolean("home_all_subscriptions_collapsed", false)
            )
        }
    }
    LaunchedEffect(refreshFromImport) {
        if (refreshFromImport > 0) {
            val refreshed = withContext(Dispatchers.IO) { store.profiles() to store.selected()?.identity }
            profiles = refreshed.first
            selectedKey = refreshed.second
            subscriptionUrls = subscriptionPrefs.getStringSet("urls", emptySet()).orEmpty().toList().sorted()
            val refreshedProfile = refreshed.second?.let { id -> refreshed.first.firstOrNull { it.identity == id } }
            val refreshedProfileIdentities = refreshed.first.mapTo(mutableSetOf()) { it.identity }
            fun isRefreshedProfileIn(url: String): Boolean {
                val ids = subscriptionPrefs.getStringSet("profiles_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)}", emptySet()).orEmpty()
                return refreshedProfile?.matchesAnyStoredIdentity(ids, refreshedProfileIdentities) == true
            }
            val selectedSubscription = subscriptionUrls.firstOrNull(::isRefreshedProfileIn)
            val savedExpandedSubscription = subscriptionPrefs.getString("home_expanded_subscription", null)
                ?.takeIf { it in subscriptionUrls }
            val lastSelectedSubscription = subscriptionPrefs.getString("home_last_selected_subscription", null)
                ?.takeIf { url -> url in subscriptionUrls && isRefreshedProfileIn(url) }
            expandedHomeSubscription = resolveExpandedSubscription(
                subscriptionUrls, savedExpandedSubscription, lastSelectedSubscription ?: selectedSubscription,
                subscriptionPrefs.getBoolean("home_all_subscriptions_collapsed", false)
            )
        }
    }
    var showServers by remember { mutableStateOf(true) }
    val homeLayoutPrefs = remember { context.getSharedPreferences("vento_home_layout", Context.MODE_PRIVATE) }
    var separateSubscriptionScroll by remember { mutableStateOf(homeLayoutPrefs.getBoolean("separate_subscription_scroll", false)) }
    // Home remains composed while Settings is open. Re-read the shared preference when returning,
    // otherwise the toggle in Settings changes disk state but the live Home UI keeps stale state.
    LaunchedEffect(homeVisible) {
        if (homeVisible) {
            separateSubscriptionScroll = homeLayoutPrefs.getBoolean("separate_subscription_scroll", false)
        }
    }
    val pingPrefs = remember { context.getSharedPreferences("vento_server_ping", Context.MODE_PRIVATE) }
    var pingResults by remember { mutableStateOf<Map<String, String>>(emptyMap()) }
    var pingCheckedAt by remember { mutableStateOf<Map<String, Long>>(emptyMap()) }
    var pingHistoryLoaded by remember { mutableStateOf(false) }
    LaunchedEffect(profiles) {
        pingHistoryLoaded = false
        val history = withContext(Dispatchers.IO) {
            profiles.mapNotNull { profile ->
                readListPing(pingPrefs, profile)?.let { profile.identity to it }
            }.toMap()
        }
        pingResults = history.mapValues { it.value.first }
        pingCheckedAt = history.mapValues { it.value.second }
        pingHistoryLoaded = true
    }
    LaunchedEffect(refreshProfilesRequest) {
        if (refreshProfilesRequest > 0) {
            val refreshed = withContext(Dispatchers.IO) { store.profiles() to store.selected()?.identity }
            profiles = refreshed.first
            selectedKey = refreshed.second
            subscriptionUrls = subscriptionPrefs.getStringSet("urls", emptySet()).orEmpty().toList().sorted()
            val history = withContext(Dispatchers.IO) {
                refreshed.first.mapNotNull { profile ->
                    readListPing(pingPrefs, profile)?.let { profile.identity to it }
                }.toMap()
            }
            pingResults = history.mapValues { it.value.first }
            pingCheckedAt = history.mapValues { it.value.second }
        }
    }
    var pingingKey by remember { mutableStateOf<String?>(null) }
    // A real proxy test performed on the Ping screen must also be visible on Home.
    // Read once on return; don't restart a scan or invalidate the catalog.
    LaunchedEffect(homeVisible) {
        if (homeVisible && pingHistoryLoaded && pingingKey == null) {
            val history = withContext(Dispatchers.IO) {
                profiles.mapNotNull { profile ->
                    readListPing(pingPrefs, profile)?.let { profile.identity to it }
                }.toMap()
            }
            if (pingingKey == null) {
                pingResults = history.mapValues { it.value.first }
                pingCheckedAt = history.mapValues { it.value.second }
            }
        }
    }
    var manualPingRequest by remember { mutableStateOf(0) }
    var pingTargetIdentities by remember { mutableStateOf<Set<String>?>(null) }
    var manualPingSource by remember { mutableStateOf<String?>(null) }
    val pingBatchGeneration = remember { java.util.concurrent.atomic.AtomicLong(0L) }
    var pingActiveIdentities by remember { mutableStateOf<Set<String>>(emptySet()) }
    var pingStatus by remember { mutableStateOf("") }
    // Completed actions should not occupy a permanent row under the connected server.
    // Keep progress and errors visible; only dismiss finished informational messages.
    LaunchedEffect(pingStatus, pingingKey) {
        val completed = pingStatus.startsWith("Подписка обновлена:") ||
            pingStatus == "Подписка удалена" ||
            pingStatus.startsWith("HTTP GET напрямую завершён:") ||
            pingStatus.startsWith("Проверено:")
        if (completed && pingingKey == null) {
            val displayed = pingStatus
            delay(4500L)
            if (pingStatus == displayed && pingingKey == null) pingStatus = ""
        }
    }
    fun logHomeAction(message: String) {
        subscriptionUiScope.launch(Dispatchers.IO) {
            DiagnosticsStore(context.applicationContext).add(message)
        }
    }
    fun requestHomePing(ids: Set<String>, source: String? = null) {
        logHomeAction("HOME_PING build=${BuildConfig.CI_RUN_NUMBER} request count=${ids.size} busy=${manualPingRequest != 0}")
        if (ids.isEmpty() || manualPingRequest != 0) {
            Toast.makeText(context, if (ids.isEmpty()) "Нет серверов для проверки" else "Проверка уже запущена", Toast.LENGTH_SHORT).show()
            return
        }
        // An explicit check replaces the periodic background check instead of being silently ignored.
        manualPingSource = source
        pingTargetIdentities = ids
        pingStatus = if (autoConnectRunning) "Пинг запустится после AUTO" else "Проверка задержки: ${ids.size} серверов…"
        Toast.makeText(context, pingStatus, Toast.LENGTH_SHORT).show()
        manualPingRequest++
    }
    var pendingSelectionId by remember { mutableStateOf<String?>(null) }
    fun selectSubscriptionProfile(url: String, profile: VpnProfile) {
        pendingSelectionId = profile.identity
        pingStatus = "Переключаю выбранный сервер…"
        Toast.makeText(context, pingStatus, Toast.LENGTH_SHORT).show()
        logHomeAction("UI_ACTION build=${BuildConfig.CI_RUN_NUMBER} server_click protocol=${profile.protocol}")
        subscriptionSelectionExecutor.execute {
            val saved = runCatching { store.select(profile) }
            Handler(Looper.getMainLooper()).post {
                if (pendingSelectionId != profile.identity) return@post
                saved.onSuccess {
                    selectedKey = profile.identity
                    setExpandedSubscription(url, cancelAuto = false)
                    subscriptionPrefs.edit()
                        .putString("selected_profile_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)}", profile.identity)
                        .putString("home_expanded_subscription", url)
                        .putBoolean("home_all_subscriptions_collapsed", false)
                        .putString("home_last_selected_subscription", url).apply()
                    if (pendingSelectionId == profile.identity) pendingSelectionId = null
                    pingStatus = ""
                    onSelectServer(profile)
                }.onFailure {
                    if (pendingSelectionId == profile.identity) pendingSelectionId = null
                    pingStatus = "Не удалось сохранить сервер: ${it.message}"
                    logHomeAction("UI_ACTION build=${BuildConfig.CI_RUN_NUMBER} selection_failed type=${it.javaClass.simpleName}")
                    Toast.makeText(context, pingStatus, Toast.LENGTH_SHORT).show()
                }
            }
        }
    }
    var autoPingRefreshTick by remember { mutableStateOf(0) }
    LaunchedEffect(homeVisible) {
        if (homeVisible) {
            autoPingRefreshTick++
            while (true) {
                kotlinx.coroutines.delay(15L * 60L * 1000L)
                autoPingRefreshTick++
            }
        }
    }
    LaunchedEffect(subscriptionUrls, profiles) {
        // Handle every newly imported subscription, not only the first one after app launch.
        // A per-subscription pending flag survives process recreation and is cleared only
        // after its profile identities are available in the local store.
        if (profiles.isNotEmpty()) {
            val pendingUrls = subscriptionUrls.filter { url ->
                subscriptionPrefs.getBoolean("initial_ping_pending_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)}", false) &&
                    subscriptionPrefs.getStringSet("profiles_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)}", emptySet()).orEmpty().any { id ->
                        profiles.any { it.identity == id }
                    }
            }
            if (pendingUrls.isNotEmpty()) {
                val targetUrl = pendingUrls.first()
                setExpandedSubscription(targetUrl, cancelAuto = false)
                val ids = pendingUrls.flatMapTo(mutableSetOf()) { url ->
                    subscriptionPrefs.getStringSet("profiles_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)}", emptySet()).orEmpty()
                }
                if (ids.isNotEmpty()) {
                    pingTargetIdentities = ids
                    manualPingRequest++
                }
                subscriptionPrefs.edit().also { editor ->
                    pendingUrls.forEach { url -> editor.remove("initial_ping_pending_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)}") }
                }.apply()
            }
        }
    }
    val isConnected = vpnState == "connected"
    val isConnecting = vpnState == "connecting"
    val isStopping = vpnState == "stopping"
    val vpnRunning = isConnected || isConnecting || isStopping
    val vpnStatusPrefs = remember(context) {
        context.getSharedPreferences(VentoVpnService.STATUS_PREFS, Context.MODE_PRIVATE)
    }
    // Read the profile confirmed by the VPN service, not merely the profile selected in the UI.
    val connectedProfileIdentity = remember(vpnState, selectionRevision) {
        if (vpnState == VentoVpnService.STATUS_CONNECTED) {
            vpnStatusPrefs.getString(VentoVpnService.KEY_ACTIVE_PROFILE_ID, null)
        } else null
    }
    var connectionElapsedSeconds by remember { mutableStateOf(0L) }
    LaunchedEffect(isConnected, homeVisible, connectedProfileIdentity) {
        if (isConnected && homeVisible) {
            // Keep the service-owned timestamp; pause UI ticks while Home is not visible.
            val storedConnectedAt = vpnStatusPrefs.getLong(VentoVpnService.KEY_CONNECTED_AT, 0L)
            val connectedAt = if (storedConnectedAt > 0L) storedConnectedAt else {
                System.currentTimeMillis().also { startedAt ->
                    vpnStatusPrefs.edit().putLong(VentoVpnService.KEY_CONNECTED_AT, startedAt).apply()
                }
            }
            while (true) {
                connectionElapsedSeconds = ((System.currentTimeMillis() - connectedAt) / 1000L).coerceAtLeast(0L)
                kotlinx.coroutines.delay(1000L)
            }
        } else if (!isConnected) {
            connectionElapsedSeconds = 0L
        }
    }
    val selectedProfile = remember(profiles, connectedProfileIdentity, selectedKey) {
        profiles.firstOrNull { it.identity == connectedProfileIdentity }
            ?: profiles.firstOrNull { it.identity == selectedKey }
    }
    val catalogRequest = remember(profiles, subscriptionUrls, refreshProfilesRequest, subscriptionSettingsRevision, homeProfilesLoaded) {
        HomeCatalogRequest(profiles, subscriptionUrls, refreshProfilesRequest, subscriptionSettingsRevision, homeProfilesLoaded)
    }
    // Prepare source membership, provider labels/groups/order and metadata once on a worker.
    // Keep that snapshot when the user visits Settings or another screen.
    val preparedCatalog by produceState<HomePreparedCatalog?>(null, catalogRequest) {
        if (catalogRequest.loaded) {
            try {
                value = withContext(Dispatchers.IO) { prepareHomeCatalog(catalogRequest, subscriptionPrefs, homeLayoutPrefs) }
            } catch (cancelled: kotlinx.coroutines.CancellationException) {
                throw cancelled
            } catch (error: Exception) {
                pingStatus = "Не удалось подготовить список серверов: ${error.message.orEmpty()}"
            }
        }
    }
    val catalogReady = preparedCatalog?.request === catalogRequest
    LaunchedEffect(catalogReady) {
        if (catalogReady) {
            if (pingStatus == "Подготавливаю список серверов…") pingStatus = ""
            logHomeAction("UI_ACTION build=${BuildConfig.CI_RUN_NUMBER} catalog_ready sources=${subscriptionUrls.size}")
        }
    }
    val homeSubscriptionProfiles = preparedCatalog?.profilesByUrl.orEmpty()
    val sourcePresentations = preparedCatalog?.presentationsByUrl.orEmpty()
    val standaloneHomeProfiles = preparedCatalog?.standalone.orEmpty()
    val openedSource = expandedHomeSubscription?.let { preparedCatalog?.sources?.get(it) }
    val mainAutoCandidates = if (catalogReady) {
        openedSource?.autoScope ?: preparedCatalog?.standaloneAutoScope
    } else null

    // Only the opened folder needs an alternative (searched/sorted/physical) row list.
    // The usual provider list is already prepared, and this cache lives outside the
    // visual Home subtree so changing tabs doesn't rebuild it.
    val openedSort = openedSource?.let { homeSubscriptionSort[it.url] ?: it.defaultSort } ?: 0
    val openedFlat = openedSource?.url?.let { it in flatHomeUrls } ?: false
    val openedQuery = openedSource?.url?.let { homeSubscriptionSearch[it].orEmpty() }.orEmpty()
    val openedPings = if (openedSort == 2 && pingingKey == null) pingResults else emptyMap()
    val openedRows = remember(openedSource, openedSort, openedFlat, openedQuery, openedPings) {
        openedSource?.let { homePreparedRows(it, openedSort, openedFlat, openedQuery, openedPings) }.orEmpty()
    }

    // Automatic checks sample a small batch; manual and per-subscription checks run in parallel.
    LaunchedEffect(profiles, manualPingRequest, pingHistoryLoaded, autoPingRefreshTick, autoConnectRunning) {
        if (!pingHistoryLoaded || autoConnectRunning) return@LaunchedEffect
        val batchGeneration = pingBatchGeneration.incrementAndGet()
        val forceAll = manualPingRequest > 0
        try {
        // Manual checks remain available; this preference controls only background auto-ping.
        if (!forceAll && (!homeVisible || !pingPrefs.getBoolean("auto_ping_enabled", true))) return@LaunchedEffect
        val now = System.currentTimeMillis()
        val lastAutomaticPingStartedAt = pingPrefs.getLong("home_auto_ping_last_started_at", 0L)
        if (!forceAll && now - lastAutomaticPingStartedAt < 15L * 60L * 1000L) return@LaunchedEffect
        val requested = pingTargetIdentities
        val candidates = if (forceAll && requested != null) {
            profiles.filter { it.identity in requested }
        } else if (forceAll) {
            profiles
        } else {
            profiles.filter { profile ->
                val lastChecked = pingCheckedAt[profile.identity] ?: 0L
                !isUdpAutoProtocol(profile.protocol) && now - lastChecked >= 15L * 60L * 1000L
            }.sortedBy { if (it.identity == selectedKey) 0 else 1 }.take(12)
        }
        if (candidates.isEmpty()) {
            if (forceAll) {
                pingStatus = "Нет серверов для проверки"
                Toast.makeText(context, pingStatus, Toast.LENGTH_SHORT).show()
                logHomeAction("HOME_PING build=${BuildConfig.CI_RUN_NUMBER} empty")
            }
        } else {
            if (forceAll) logHomeAction("HOME_PING build=${BuildConfig.CI_RUN_NUMBER} start total=${candidates.size} udp=${candidates.count { isUdpAutoProtocol(it.protocol) }}")
            if (!forceAll) pingPrefs.edit().putLong("home_auto_ping_last_started_at", now).apply()
            pingActiveIdentities = candidates.mapTo(mutableSetOf()) { it.identity }
            val tcpCandidates = candidates.filterNot { isUdpAutoProtocol(it.protocol) }
            val udpCandidates = candidates.filter { isUdpAutoProtocol(it.protocol) }
            pingStatus = if (forceAll) "Проверка задержки: ${candidates.size} серверов…" else "Обновление устаревших результатов"
            pingingKey = "batch"
            val checked = if (tcpCandidates.isEmpty()) emptyList() else withContext(Dispatchers.IO) {
                val network = AndroidDefaultNetworkMonitor.findPhysicalNetwork(context)
                    ?: return@withContext emptyList()
                val executor = Executors.newFixedThreadPool(minOf(16, tcpCandidates.size))
                try {
                    val completion = java.util.concurrent.ExecutorCompletionService<Pair<String, String>>(executor)
                    tcpCandidates.forEach { profile ->
                        completion.submit(Callable {
                            val value = runCatching {
                                // Resolve DNS before starting the timer: show TCP connect latency,
                                // not DNS lookup time mixed into the ping value.
                                val address = network.getAllByName(profile.server).firstOrNull()
                                    ?: error("DNS")
                                val started = System.nanoTime()
                                network.socketFactory.createSocket().use { socket ->
                                    socket.tcpNoDelay = true
                                    socket.connect(InetSocketAddress(address, profile.port), 700)
                                }
                                val latency = ((System.nanoTime() - started) / 1_000_000L).coerceAtLeast(1)
                                profile.identity to "$latency мс · TCP"
                            }.getOrElse { error ->
                                profile.identity to if (error is java.net.UnknownHostException || error.message == "DNS") "Нет ответа · DNS" else "Нет ответа · TCP"
                            }
                            value
                        })
                    }
                    // One deadline for the batch; publish and persist every completed check
                    // instead of keeping the UI blank until the slowest server finishes.
                    val deadline = System.nanoTime() + java.util.concurrent.TimeUnit.SECONDS.toNanos(12)
                    val results = mutableListOf<Pair<String, String>>()
                    val pending = ArrayList<Pair<String, String>>(8)
                    var lastPublished = SystemClock.elapsedRealtime()
                    suspend fun flushResults() {
                        coroutineContext.ensureActive()
                        if (pending.isEmpty() || pingBatchGeneration.get() != batchGeneration) return
                        val batch = pending.toMap()
                        pending.clear()
                        val checkedAt = System.currentTimeMillis()
                        val editor = pingPrefs.edit()
                        batch.forEach { (identity, value) ->
                            editor.putString(identity, value).putLong("${identity}:checked_at", checkedAt)
                        }
                        editor.apply()
                        val completed = results.size
                        withContext(Dispatchers.Main) {
                            if (pingBatchGeneration.get() == batchGeneration) {
                                pingResults = pingResults + batch
                                pingCheckedAt = pingCheckedAt + batch.keys.associateWith { checkedAt }
                                pingActiveIdentities = pingActiveIdentities - batch.keys
                                pingStatus = "Проверено: $completed из ${candidates.size}"
                            }
                        }
                        lastPublished = SystemClock.elapsedRealtime()
                    }
                    while (results.size < tcpCandidates.size) {
                        coroutineContext.ensureActive()
                        val remaining = deadline - System.nanoTime()
                        if (remaining <= 0L) break
                        val future = completion.poll(minOf(remaining, 120_000_000L), java.util.concurrent.TimeUnit.NANOSECONDS)
                        val item = future?.let { runCatching { it.get() }.getOrNull() }
                        if (item != null) {
                            results += item
                            pending += item
                        }
                        if (pending.size >= 8 || SystemClock.elapsedRealtime() - lastPublished >= 120L) flushResults()
                    }
                    flushResults()
                    results
                } finally {
                    executor.shutdownNow()
                }
            }
            if (pingBatchGeneration.get() != batchGeneration) return@LaunchedEffect
            // UDP protocols cannot be measured by a TCP handshake. A manual check
            // runs the real headless proxy test only while the core is available.
            // Never interrupt an active VPN, AUTO or another diagnostic session.
            var udpChecked = 0
            var udpOk = 0
            if (forceAll) for ((index, profile) in udpCandidates.withIndex()) {
                kotlinx.coroutines.currentCoroutineContext().ensureActive()
                pingStatus = "URLTest UDP: ${index + 1} из ${udpCandidates.size}"
                val measurement = withContext(Dispatchers.IO) {
                    val runId = runCatching { VentoProbeSession.startIfIdle(context, profile) }.getOrNull()
                        ?: return@withContext null
                    try {
                        val result = VentoProbeSession.test(runId, url = "https://www.gstatic.com/generate_204", timeoutMillis = 3_000)
                        if (!VentoProbeSession.owns(runId)) return@withContext null
                        kotlinx.coroutines.currentCoroutineContext().ensureActive()
                        val label = if (result.error.isBlank() && result.delayMillis > 0L)
                            "${result.delayMillis} мс · URLTest OK" else "Нет ответа · URLTest"
                        val checkedAt = System.currentTimeMillis()
                        pingPrefs.edit().putString("${profile.identity}:outbound_probe_result", label)
                            .putLong("${profile.identity}:outbound_probe_checked_at", checkedAt).apply()
                        label to checkedAt
                    } finally {
                        VentoProbeSession.stop(runId)
                    }
                }
                if (measurement == null) {
                    pingActiveIdentities = pingActiveIdentities - profile.identity
                    continue
                }
                if (pingBatchGeneration.get() != batchGeneration) return@LaunchedEffect
                udpChecked++
                if (measurement.first.firstOrNull()?.isDigit() == true) udpOk++
                pingResults = pingResults + (profile.identity to measurement.first)
                pingCheckedAt = pingCheckedAt + (profile.identity to measurement.second)
                pingActiveIdentities = pingActiveIdentities - profile.identity
            }
            pingActiveIdentities = emptySet()
            pingingKey = null
            val tcpOk = checked.count { it.second.firstOrNull()?.isDigit() == true }
            val totalChecked = checked.size + udpChecked
            val skippedUdp = udpCandidates.size - udpChecked
            pingStatus = "Проверено: $totalChecked из ${candidates.size}" +
                (if (tcpCandidates.isNotEmpty()) " · TCP: $tcpOk из ${checked.size}" else "") +
                (if (udpCandidates.isNotEmpty()) " · URLTest UDP: $udpOk из $udpChecked" else "") +
                (if (skippedUdp > 0) " · UDP без замера: $skippedUdp (VPN/ядро занято или нет сети)" else "")
            if (forceAll) {
                logHomeAction("HOME_PING build=${BuildConfig.CI_RUN_NUMBER} finish checked=$totalChecked tcp_ok=$tcpOk udp=$udpChecked")
                Toast.makeText(context, pingStatus, Toast.LENGTH_LONG).show()
            }
        }
        if (forceAll && pingBatchGeneration.get() == batchGeneration) {
            manualPingRequest = 0
            manualPingSource = null
            pingTargetIdentities = null
        }
        } catch (cancelled: kotlinx.coroutines.CancellationException) {
            throw cancelled
        } catch (error: Exception) {
            if (pingBatchGeneration.get() == batchGeneration) {
                pingStatus = "Ошибка проверки: ${error.message.orEmpty()}"
                logHomeAction("HOME_PING build=${BuildConfig.CI_RUN_NUMBER} failed type=${error.javaClass.simpleName}")
                if (forceAll) {
                    manualPingRequest = 0
                    manualPingSource = null
                    pingTargetIdentities = null
                    Toast.makeText(context, pingStatus, Toast.LENGTH_SHORT).show()
                }
            }
        } finally {
            // A cancelled old job must not reset state belonging to a newer batch.
            if (pingBatchGeneration.get() == batchGeneration) {
                pingActiveIdentities = emptySet()
                pingingKey = null
            }
        }
    }

    fun requestHomeHttpGet(url: String, snapshot: List<VpnProfile>) {
        if (snapshot.isEmpty() || httpGetTestingFor != null) return
        httpGetTestingFor = url
        pingStatus = "HTTP GET напрямую: 0 из ${snapshot.size}"
        Thread({
            val network = AndroidDefaultNetworkMonitor.findPhysicalNetwork(context)
            val executor = Executors.newFixedThreadPool(minOf(24, snapshot.size.coerceAtLeast(1)))
            val results = try {
                val completion = java.util.concurrent.ExecutorCompletionService<Pair<String, String>>(executor)
                snapshot.forEach { profile ->
                    completion.submit(Callable {
                        val result = runCatching {
                            check(network != null) { "Нет физической сети" }
                            val scheme = if (profile.port == 443 || profile.port == 8443) "https" else "http"
                            val connection = network.openConnection(java.net.URL("$scheme://${profile.server}:${profile.port}/")) as java.net.HttpURLConnection
                            connection.requestMethod = "GET"
                            connection.connectTimeout = 1500
                            connection.readTimeout = 1500
                            connection.instanceFollowRedirects = false
                            try {
                                val code = connection.responseCode
                                "HTTP $code"
                            } finally {
                                connection.disconnect()
                            }
                        }.getOrElse { "Нет HTTP-ответа: ${it.javaClass.simpleName}" }
                        profile.identity to result
                    })
                }
                val completedResults = mutableListOf<Pair<String, String>>()
                val deadline = System.nanoTime() + java.util.concurrent.TimeUnit.SECONDS.toNanos(60)
                while (completedResults.size < snapshot.size) {
                    val remaining = deadline - System.nanoTime()
                    if (remaining <= 0L) break
                    val future = completion.poll(remaining, java.util.concurrent.TimeUnit.NANOSECONDS) ?: break
                    val completedResult = runCatching { future.get() }.getOrNull() ?: continue
                    val checkedAt = System.currentTimeMillis()
                    pingPrefs.edit()
                        .putString("${completedResult.first}:http_get_result", completedResult.second)
                        .putLong("${completedResult.first}:http_get_checked_at", checkedAt)
                        .apply()
                    completedResults += completedResult
                    val completedCount = completedResults.size
                    Handler(Looper.getMainLooper()).post {
                        pingStatus = "HTTP GET напрямую: $completedCount из ${snapshot.size}"
                    }
                }
                // DNS or a stalled socket may outlive connect/read timeouts.
                // Mark every unfinished probe after the batch deadline.
                val completedIds = completedResults.mapTo(mutableSetOf()) { it.first }
                val timedOut = snapshot.asSequence()
                    .filterNot { it.identity in completedIds }
                    .map { it.identity to "Тайм-аут проверки" }
                    .toList()
                val timeoutAt = System.currentTimeMillis()
                timedOut.forEach { (identity, result) ->
                    pingPrefs.edit()
                        .putString("${identity}:http_get_result", result)
                        .putLong("${identity}:http_get_checked_at", timeoutAt)
                        .apply()
                }
                completedResults + timedOut
            } finally {
                executor.shutdownNow()
            }
            Handler(Looper.getMainLooper()).post {
                httpGetTestingFor = null
                pingStatus = "HTTP GET напрямую завершён: ${results.count { it.second.startsWith("HTTP ") }} из ${results.size} ответили"
            }
        }, "Vento-direct-http-get").start()
    }

    fun refreshHomeSubscription(url: String, requestedMode: String? = null, showFeedback: Boolean = true) {
        if (url !in refreshingSubscriptionUrls) {
            refreshingSubscriptionUrls = refreshingSubscriptionUrls + url
            pingStatus = "Обновляю подписку…"
            if (showFeedback) Toast.makeText(context, pingStatus, Toast.LENGTH_SHORT).show()
            Thread({
                val result = runCatching {
                    val refreshDiagnostics = DiagnosticsStore(context)
                    refreshDiagnostics.add("HOME_REFRESH start build=${BuildConfig.CI_RUN_NUMBER}")
                    val generation = com.vento.vpn.platform.SubscriptionMutationLock.generation(subscriptionPrefs, url)
                    val download = SubscriptionRequestIdentity.load(context, url, requestedMode = requestedMode)
                    refreshDiagnostics.add("HOME_REFRESH formats=${download.counts}")
                    val fetched = download.fetched
                    refreshDiagnostics.add("HOME_REFRESH fetch status=${fetched.httpStatusCode} bytes=${fetched.responseBytes} format=${fetched.responseFormat} detected_uris=${fetched.detectedUriCount}")
                    VpnSubscriptionParser.diagnosticLayers(fetched.payload).forEach { layer ->
                        refreshDiagnostics.add("HOME_REFRESH decode $layer")
                    }
                    val parsedSubscription = download.parsed
                    com.vento.vpn.platform.SubscriptionMutationLock.withCurrent(subscriptionPrefs, url, generation) {
                        val entries = parsedSubscription.entries
                        refreshDiagnostics.add("HOME_REFRESH parse profiles=${entries.size} unique_identities=${entries.map { it.second.identity }.distinct().size} groups=${parsedSubscription.groups.size}")
                        if (parsedSubscription.skippedTypes.isNotEmpty()) refreshDiagnostics.add("HOME_REFRESH skipped_categories=${parsedSubscription.skippedTypes.size} types=${VpnSubscriptionParser.diagnosticSkippedSummary(parsedSubscription.skippedTypes)}")
                        require(entries.isNotEmpty()) { "Подписка не содержит серверов" }
                        val key = com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)
                        val previousSubscriptionIds = subscriptionPrefs
                            .getStringSet("profiles_$key", emptySet()).orEmpty()
                        SubscriptionRequestIdentity.checkReplacement(
                            previousSubscriptionIds.size, subscriptionPrefs.getString("client_winner_$key", null),
                            requestedMode != null && requestedMode != SubscriptionRequestIdentity.sourceMode(context, url), download
                        )
                        val saved = store.saveAllAndGetProfiles(entries)
                        val newSubscriptionIds = entries.mapTo(mutableSetOf()) { it.second.identity }
                        refreshDiagnostics.add("HOME_REFRESH source_membership parsed=${entries.size} unique=${newSubscriptionIds.size} previous=${previousSubscriptionIds.size}")
                        val otherSubscriptionIds = subscriptionPrefs
                            .getStringSet("urls", emptySet()).orEmpty()
                            .asSequence()
                            .filter { it != url }
                            .flatMap { otherUrl ->
                                subscriptionPrefs.getStringSet("profiles_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, otherUrl)}", emptySet()).orEmpty().asSequence()
                            }
                            .toSet()
                        val obsoleteIds = previousSubscriptionIds - newSubscriptionIds - otherSubscriptionIds
                        val editor = subscriptionPrefs.edit()
                            .putStringSet("profiles_$key", newSubscriptionIds)
                            .putString("provider_order_$key", com.vento.vpn.core.profile.encodeProviderOrder(entries, parsedSubscription.providerOrder))
                            .putInt("provider_sort_$key", fetched?.providerSortMode ?: providerSortMode(parsedSubscription.metadata["subscriptions-sort-type"]) ?: 0)
                            .putString("profile_names_$key", encodeSubscriptionProfileNames(entries))
                            .putString("client_counts_$key", download.counts)
                            .putString("client_winner_$key", download.winner)
                            .putString("groups_$key", SingBoxConfigImporter.encodeGroups(parsedSubscription.groups))
                            .putInt("presentation_schema_$key", SUBSCRIPTION_PRESENTATION_SCHEMA)
                            .putString("runtime_policy_$key", parsedSubscription.runtimePolicy ?: "")
                            .putLong("updated_$key", fetched.fetchedAtEpochMillis)
                        fetched.uploadBytes?.let { editor.putLong("upload_$key", it) } ?: editor.remove("upload_$key")
                        fetched.downloadBytes?.let { editor.putLong("download_$key", it) } ?: editor.remove("download_$key")
                        fetched.totalBytes?.let { editor.putLong("total_$key", it) } ?: editor.remove("total_$key")
                        fetched.expiresAtEpochSeconds?.let { editor.putLong("expire_$key", it) } ?: editor.remove("expire_$key")
                        fetched.title?.let { editor.putString("title_$key", it) } ?: editor.remove("title_$key")
                        fetched.description?.let { editor.putString("description_$key", it) } ?: editor.remove("description_$key")
                        fetched.supportUrl?.let { editor.putString("support_$key", it) } ?: editor.remove("support_$key")
                        fetched.webPageUrl?.let { editor.putString("webpage_$key", it) } ?: editor.remove("webpage_$key")
                        fetched.renewUrl?.let { editor.putString("renew_$key", it) } ?: editor.remove("renew_$key")
                        fetched.subExpireEnabled?.let { editor.putBoolean("sub_expire_$key", it) } ?: editor.remove("sub_expire_$key")
                        fetched.subExpireButtonLink?.let { editor.putString("sub_expire_link_$key", it) } ?: editor.remove("sub_expire_link_$key")
                        fetched.subInfoText?.let { editor.putString("sub_info_text_$key", it) } ?: editor.remove("sub_info_text_$key")
                        fetched.subInfoColor?.let { editor.putString("sub_info_color_$key", it) } ?: editor.remove("sub_info_color_$key")
                        fetched.subInfoButtonText?.let { editor.putString("sub_info_button_text_$key", it) } ?: editor.remove("sub_info_button_text_$key")
                        fetched.subInfoButtonLink?.let { editor.putString("sub_info_button_link_$key", it) } ?: editor.remove("sub_info_button_link_$key")
                        fetched.deviceLimitMessage?.let { editor.putString("device_limit_message_$key", it) } ?: editor.remove("device_limit_message_$key")
                        if (fetched.updateIntervalHours != null) {
                            editor.putLong("provider_interval_hours_$key", fetched.updateIntervalHours)
                            if (!subscriptionPrefs.contains("custom_interval_hours_$key")) editor.putLong("interval_hours_$key", fetched.updateIntervalHours)
                        } else if (!subscriptionPrefs.contains("custom_interval_hours_$key")) {
                            editor.remove("provider_interval_hours_$key")
                            editor.putLong("interval_hours_$key", 6L)
                        }
                        if (requestedMode != null) {
                            editor.putString("client_mode_$key", SubscriptionRequestIdentity.storedMode(requestedMode))
                        }
                        editor.putLong("refresh_generation_$key", generation + 1L)
                        check(editor.commit())
                        refreshDiagnostics.add("HOME_REFRESH membership_saved source_profiles=${newSubscriptionIds.size} obsolete=${obsoleteIds.size} other_sources=${otherSubscriptionIds.size}")
                        if (obsoleteIds.isNotEmpty()) {
                            store.removeAll(profilesToRemoveAfterSubscriptionRefresh(saved, obsoleteIds, newSubscriptionIds, otherSubscriptionIds))
                        }
                        com.vento.vpn.platform.SubscriptionAutoRefresh.schedule(context, url, fetched.updateIntervalHours)
                        newSubscriptionIds.size
                    }
                }
                Handler(Looper.getMainLooper()).post {
                    refreshingSubscriptionUrls = refreshingSubscriptionUrls - url
                    result.onSuccess { count ->
                        refreshProfilesRequest++
                        pingStatus = "Подписка обновлена: $count серверов"
                        if (showFeedback) Toast.makeText(context, pingStatus, Toast.LENGTH_SHORT).show()
                    }.onFailure { error ->
                        val reason = if (error is SubscriptionRequestIdentity.SmallerSubscriptionException) "smaller_response_preserved" else "update_failed"
                        DiagnosticsStore(context).add("HOME_REFRESH failed reason=$reason")
                        pingStatus = if (error is SubscriptionRequestIdentity.SmallerSubscriptionException) error.message.orEmpty()
                        else "Ошибка обновления: ${error.message ?: "неизвестная ошибка"}"
                        if (showFeedback) Toast.makeText(context, pingStatus, Toast.LENGTH_LONG).show()
                    }
                }
            }, "Vento-home-subscription-refresh").start()
        }
    }

    // A previous APK stored flattened physical nodes, so upgrading must re-read
    // the provider document once instead of trying to guess the lost titles.
    LaunchedEffect(homeVisible, expandedHomeSubscription, autoConnectRunning, profiles) {
        val url = expandedHomeSubscription ?: return@LaunchedEffect
        if (!homeVisible || autoConnectRunning || !url.startsWith("https://", true) || profiles.isEmpty()) return@LaunchedEffect
        val key = com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)
        if (!subscriptionPrefs.getBoolean("auto_refresh_$key", true)) return@LaunchedEffect
        if (subscriptionPrefs.getInt("presentation_schema_$key", 0) >= SUBSCRIPTION_PRESENTATION_SCHEMA ||
            subscriptionPrefs.getInt("presentation_attempt_$key", 0) >= SUBSCRIPTION_PRESENTATION_SCHEMA) return@LaunchedEffect
        if (url in refreshingSubscriptionUrls) return@LaunchedEffect
        subscriptionPrefs.edit().putInt("presentation_attempt_$key", SUBSCRIPTION_PRESENTATION_SCHEMA).apply()
        refreshHomeSubscription(url, showFeedback = false)
    }

    // Retain controller/effects and saveable scroll state, but do not compose or measure
    // the whole Home list behind Settings, Profiles, or diagnostics.
    val visibleHomeState = rememberSaveableStateHolder()
    if (homeVisible) {
        visibleHomeState.SaveableStateProvider("home-visible-content") {
    val homeTop: @Composable () -> Unit = {
        Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(3.dp)) {
        Row(
            Modifier.fillMaxWidth().height(34.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            IconButton(onClick = onOpenSettings, modifier = Modifier.size(36.dp)) {
                Icon(Icons.Default.Settings, contentDescription = "Настройки", tint = Color(0xFFE7E4F5), modifier = Modifier.size(19.dp))
            }
            Column(Modifier.weight(1f), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.Center) {
                Text("VENTO", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.ExtraBold, fontSize = 17.sp, letterSpacing = 1.2.sp, lineHeight = 17.sp)
                Text("Защита соединения", color = Muted, fontSize = 8.sp, lineHeight = 9.sp)
            }
            Box {
                FilledIconButton(
                    onClick = { addActionsExpanded = true },
                    modifier = Modifier.size(36.dp),
                    colors = IconButtonDefaults.filledIconButtonColors(
                        containerColor = Color(0xFF242044),
                        contentColor = Color(0xFFDCD6FF)
                    )
                ) {
                    Icon(Icons.Default.Add, contentDescription = "Добавить", modifier = Modifier.size(22.dp))
                }
                DropdownMenu(
                    expanded = addActionsExpanded,
                    onDismissRequest = { addActionsExpanded = false },
                    modifier = Modifier.width(286.dp)
                        .background(Color(0xFF101A2D), RoundedCornerShape(18.dp))
                        .border(1.dp, Color(0xFF354563), RoundedCornerShape(18.dp))
                ) {
                    Text(
                        "Добавить",
                        color = Color.White,
                        fontWeight = FontWeight.Bold,
                        fontSize = 17.sp,
                        modifier = Modifier.padding(start = 14.dp, top = 10.dp, bottom = 2.dp)
                    )
                    Text(
                        "Выберите способ импорта",
                        color = Muted,
                        fontSize = 11.sp,
                        modifier = Modifier.padding(start = 14.dp, bottom = 8.dp)
                    )
                    AddActionRow(Icons.Default.Link, "По ссылке", "Добавить подписку по URL") {
                        addActionsExpanded = false
                        subscriptionLinkInput = ""
                        showSubscriptionLinkDialog = true
                    }
                    AddActionRow(Icons.Default.QrCodeScanner, "QR-код", "Сканировать ссылку или профиль") {
                        addActionsExpanded = false
                        subscriptionLinkInput = ""
                        homeQrScanLauncher.launch(
                            ScanOptions()
                                .setDesiredBarcodeFormats(ScanOptions.QR_CODE)
                                .setPrompt("Наведите камеру на QR-код")
                                .setBeepEnabled(false)
                                .setOrientationLocked(false)
                        )
                    }
                    AddActionRow(Icons.Default.FolderOpen, "Из файла", "Импортировать TXT или JSON") {
                        addActionsExpanded = false
                        homeFileImportLauncher.launch(arrayOf("text/*", "application/json", "application/octet-stream"))
                    }
                    AddActionRow(Icons.Default.Edit, "Ручной ввод", "Вставить ссылку или конфигурацию") {
                        addActionsExpanded = false
                        subscriptionLinkInput = ""
                        subscriptionImportMessage = null
                        showSubscriptionLinkDialog = true
                    }
                }
            }
        }

        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(28.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.background)
        ) {
            Column(
                Modifier.fillMaxWidth().padding(vertical = 4.dp, horizontal = 16.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(2.dp)
            ) {
                Surface(
                    color = if (isConnected) Color(0xFF164A46) else Color(0xFF29266A),
                    shape = RoundedCornerShape(50)
                ) {
                    Row(Modifier.padding(horizontal = 12.dp, vertical = 3.dp), verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Default.Shield, null, tint = if (isConnected) Color(0xFF62E0CF) else Accent, modifier = Modifier.size(15.dp))
                        Spacer(Modifier.width(6.dp))
                        Text(
                            when {
                                isStopping -> "ОТКЛЮЧЕНИЕ"
                                isConnecting -> "ПОДКЛЮЧЕНИЕ"
                                isConnected -> "ЗАЩИЩЕНО"
                                else -> "НЕ ПОДКЛЮЧЕНО"
                            },
                            color = if (isConnected) Color(0xFF62E0CF) else Color(0xFFC7BEFF),
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = FontWeight.Bold
                        )
                    }
                }
                EnergyPowerButton(
                    connected = isConnected,
                    connecting = isConnecting,
                    stopping = isStopping,
                    onClick = onToggleVpn
                )
                Button(
                    onClick = {
                        val scope = mainAutoCandidates
                        logHomeAction("UI_ACTION build=${BuildConfig.CI_RUN_NUMBER} auto_click ready=$catalogReady count=${scope?.identities?.size ?: 0}")
                        when {
                            autoConnectRunning -> onAutoConnect(AutoConnectMode.FAST, scope ?: AutoCandidateScope(emptyMap()))
                            !catalogReady -> {
                                pingStatus = "Подготавливаю список серверов…"
                                Toast.makeText(context, pingStatus, Toast.LENGTH_SHORT).show()
                            }
                            scope == null -> {
                                pingStatus = "Откройте нужную подписку для AUTO"
                                Toast.makeText(context, pingStatus, Toast.LENGTH_SHORT).show()
                            }
                            scope.identities.isEmpty() -> {
                                pingStatus = "В открытой подписке нет серверов для AUTO"
                                Toast.makeText(context, pingStatus, Toast.LENGTH_SHORT).show()
                            }
                            else -> onAutoConnect(AutoConnectMode.FAST, scope)
                        }
                    },
                    enabled = autoConnectRunning || (profiles.isNotEmpty() && !isConnecting && !isStopping),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.Default.AutoAwesome, contentDescription = null, modifier = Modifier.size(17.dp))
                    Spacer(Modifier.width(8.dp))
                    Text(when {
                        autoConnectRunning -> "ОТМЕНИТЬ АВТО"
                        expandedHomeSubscription != null -> "АВТО · ЭТА ПОДПИСКА"
                        subscriptionUrls.isNotEmpty() -> "АВТО · ВЫБЕРИТЕ ПОДПИСКУ"
                        else -> "АВТО · WI-FI / LTE"
                    }, fontSize = 12.sp)
                }
                if (isConnecting || isStopping || vpnState == VentoVpnService.STATUS_FAILED ||
                    autoConnectRunning || vpnMessage.startsWith("Auto") || vpnMessage.startsWith("Откройте нужную подписку") || vpnMessage.startsWith("В выбранной подписке") || (vpnMessage.startsWith("Подключено:") && (!isConnected || selectedProfile == null)) ||
                    vpnMessage.startsWith("Все ") || vpnMessage.startsWith("Нет подходящих серверов") || vpnMessage.startsWith("Нет серверов") || vpnMessage.startsWith("Первые TCP") || vpnMessage.startsWith("Ошибка Auto") || vpnMessage.startsWith("Для первичной HTTPS") ||
                    vpnMessage.startsWith("Автоподключение отменено") || vpnMessage.startsWith("AUTO не нашёл") ||
                    vpnMessage.startsWith("Не удалось подключиться") || vpnMessage.startsWith("Быстрый AUTO") ||
                    vpnMessage.startsWith("AUTO:") || vpnMessage.startsWith("Нет LTE-серверов") || vpnMessage.startsWith("Нет обычных серверов") ||
                    vpnMessage.startsWith("Нет физической сети") || vpnMessage.startsWith("Сеть изменилась")) {
                    Text(vpnMessage, color = if (vpnMessage.startsWith("Подключено:")) Color(0xFF62E0CF) else Muted,
                        style = MaterialTheme.typography.labelSmall)
                }
                selectedProfile?.let { profile ->
                    val lastSource = subscriptionPrefs.getString("home_last_selected_subscription", null)
                    val source = lastSource?.let { sourcePresentations[it] }
                    val displayProfile = lastSource?.let { homeSubscriptionProfiles[it] }?.firstOrNull { it.identity == profile.identity } ?: profile
                    val logicalTitle = source?.groups?.firstOrNull { !it.group.isAutomatic() &&
                        !it.group.isHeader() && it.primaryMember()?.identity == profile.identity }?.group?.name
                        ?: source?.rootProfiles?.firstOrNull { it.identity == profile.identity }?.displayServerTitle()
                        ?: source?.groups?.firstOrNull { it.group.isAutomatic() &&
                            it.members.any { member -> member.identity == profile.identity } }?.group?.name
                    val autoTitle = subscriptionPrefs.getString("home_auto_title", null)
                        ?.takeIf { subscriptionPrefs.getString("home_auto_title_id", null) == profile.identity && it.isNotBlank() }
                    Text(autoTitle ?: logicalTitle ?: displayProfile.displayServerTitle(), color = Color.White, fontWeight = FontWeight.SemiBold,
                        style = MaterialTheme.typography.bodyMedium, maxLines = 2)
                    HomeConnectionTimer(isConnected) { connectionElapsedSeconds }
                } ?: Text("Сервер не выбран", color = Color(0xFFB7BCE0), style = MaterialTheme.typography.bodySmall)
            }
        }

        // One compact action bar; subscription cards already carry their own titles and counts.
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            TextButton(
                onClick = onOpenServers,
                modifier = Modifier.weight(1f),
                contentPadding = PaddingValues(horizontal = 3.dp)
            ) {
                Icon(Icons.Default.List, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(4.dp))
                Text("Все серверы", fontSize = 12.sp, maxLines = 1)
            }
            if (expandedHomeSubscription != null) {
                IconButton(
                    onClick = { setExpandedSubscription(null) },
                    modifier = Modifier.size(42.dp)
                ) {
                    Icon(Icons.Default.ExpandLess, contentDescription = "Свернуть подписку", tint = Muted)
                }
            }
            TextButton(
                onClick = { onOpenProfiles("manage") },
                modifier = Modifier.weight(1f),
                contentPadding = PaddingValues(horizontal = 3.dp)
            ) {
                Icon(Icons.Default.FolderOpen, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(4.dp))
                Text("Управление", fontSize = 12.sp, maxLines = 1)
            }
        }
        if (preparedCatalog == null && !catalogReady && subscriptionUrls.isNotEmpty()) {
            Text("Подготавливаю подписки…", color = Muted, style = MaterialTheme.typography.labelSmall)
        }
        // Keep actual progress/errors, but no idle or duplicate selected-server line.
        if (pingStatus.isNotBlank() || pingActiveIdentities.isNotEmpty()) {
            Row(
                Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text(pingStatus, modifier = Modifier.weight(1f),
                    color = if (pingingKey != null) Accent else Muted,
                    style = MaterialTheme.typography.labelSmall)
                if (pingActiveIdentities.isNotEmpty()) {
                    if (homeVisible) HomePingLiveBars()
                    Text("${pingActiveIdentities.size}", color = Accent, style = MaterialTheme.typography.labelSmall)
                }
            }
        }
        }
    }

    val sections = subscriptionUrls.mapNotNull { url ->
        val prepared = preparedCatalog?.sources?.get(url) ?: return@mapNotNull null
        androidx.compose.runtime.key(url) {
            val expanded = expandedHomeSubscription == url
            val sourceProfiles = prepared.profiles
            val subscriptionKey = prepared.key
            val subscriptionGroups = prepared.groups
            val displaySubscriptionTitle = prepared.title
            val subscriptionDescription = prepared.string("description")?.takeIf { it.isNotBlank() }
            val subscriptionDeviceLimitMessage = prepared.string("device_limit_message")?.takeIf { it.isNotBlank() }
            val subscriptionSubExpireEnabled = prepared.boolean("sub_expire")
            val subscriptionSubExpireLink = prepared.string("sub_expire_link")
            val subscriptionSubInfoText = prepared.string("sub_info_text")?.takeIf { it.isNotBlank() && it != "0" }
            val subscriptionSubInfoColor = prepared.string("sub_info_color") ?: "blue"
            val subscriptionSubInfoButtonText = prepared.string("sub_info_button_text")?.takeIf { it.isNotBlank() }
            val subscriptionSubInfoButtonLink = prepared.string("sub_info_button_link")
            val subscriptionSupportUrl = prepared.string("support")?.takeIf { it.startsWith("https://", true) }
            val subscriptionRenewUrl = prepared.string("renew")?.takeIf { it.startsWith("https://", true) || it.startsWith("http://", true) }
            val subscriptionWebPageUrl = prepared.string("webpage")?.takeIf { it.startsWith("https://", true) || it.startsWith("http://", true) }
            val subscriptionTotal = prepared.long("total")
            val subscriptionExpiresAt = prepared.long("expire")
            val sortMode = homeSubscriptionSort[url] ?: prepared.defaultSort
            val subscriptionSearchQuery = homeSubscriptionSearch[url].orEmpty()
            val showGroups = subscriptionGroups.isNotEmpty() && url !in flatHomeUrls
            val fullPresentation = prepared.presentation
            val logicalTotal = prepared.logicalTotal
            val logicalRows = if (expanded) openedRows else emptyList()
            val rowContent: @Composable (SubscriptionServerRow) -> Unit = { row ->
                                        when (row) {
                                            is SubscriptionServerRow.Auto -> {
                                                val group = row.presented.group
                                                val members = row.presented.members
                                                val primary = row.presented.primaryMember()
                                                val active = isConnected && members.any { it.identity == connectedProfileIdentity }
                                                val pending = primary != null && (pendingSelectionId == primary.identity || (isConnecting && selectedKey == primary.identity))
                                                val enabled = !group.isHeader() && members.isNotEmpty() && !autoConnectRunning && (!vpnRunning || isConnected)
                                                Row(
                                                    Modifier.fillMaxWidth()
                                                        .then(if (active) Modifier.border(1.dp, Color.White.copy(alpha = 0.22f), RoundedCornerShape(12.dp)) else Modifier)
                                                        .clickable(enabled = enabled) {
                                                            if (group.isAutomatic()) {
                                                                logHomeAction("UI_ACTION build=${BuildConfig.CI_RUN_NUMBER} provider_auto_click count=${members.size}")
                                                                Toast.makeText(context, "AUTO: проверяю серверы группы…", Toast.LENGTH_SHORT).show()
                                                                onAutoConnect(AutoConnectMode.FAST, subscriptionAutoScope(url, members.map { it.identity }.toSet()))
                                                            } else primary?.let { selectSubscriptionProfile(url, it.withDisplayName(group.name)) }
                                                        }
                                                        .padding(start = 8.dp, end = 6.dp, top = 7.dp, bottom = 7.dp),
                                                    verticalAlignment = Alignment.CenterVertically
                                                ) {
                                                    Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                                        Text(group.name, color = if (group.isHeader()) Muted else Color.White,
                                                            style = MaterialTheme.typography.titleSmall,
                                                            fontWeight = if (active) FontWeight.Bold else FontWeight.SemiBold)
                                                        if (!group.isHeader() && primary != null) CompactServerMeta(primary)
                                                        group.description?.takeIf { it.isNotBlank() && it != group.name }?.let {
                                                            Text(it, color = Muted, style = MaterialTheme.typography.labelSmall)
                                                        }
                                                        if (!group.isHeader() && primary != null) {
                                                            if (active) Text("ПОДКЛЮЧЕНО", color = Color(0xFF72E6A2), style = MaterialTheme.typography.labelSmall)
                                                            else if (pending && !group.isAutomatic()) Text("ПОДКЛЮЧЕНИЕ…", color = Accent, style = MaterialTheme.typography.labelSmall)
                                                        }
                                                    }
                                                    if (!group.isHeader() && primary != null) {
                                                        if (group.isAutomatic()) Icon(Icons.Default.AutoAwesome, "Автовыбор", tint = if (enabled) Accent else Muted, modifier = Modifier.size(19.dp))
                                                        else HomePingAction(pingResults[primary.identity], primary.identity in pingActiveIdentities, manualPingRequest == 0) {
                                                            requestHomePing(setOf(primary.identity), url)
                                                        }
                                                    }
                                                }
                                            }
                                            is SubscriptionServerRow.Node -> {
                                                val profile = row.profile
                                        val active = profile.identity == selectedKey
                                        val pending = pendingSelectionId == profile.identity || (isConnecting && active)
                                        Row(
                                            modifier = Modifier.fillMaxWidth()
                                                .clickable(enabled = !autoConnectRunning) { selectSubscriptionProfile(url, profile) }
                                                .padding(start = 18.dp, end = 6.dp, top = 7.dp, bottom = 7.dp)
                                                .then(if (active) Modifier.drawBehind {
                                                                                val radius = androidx.compose.ui.geometry.CornerRadius(12.dp.toPx())
                                                                                drawRoundRect(Color.White.copy(alpha = 0.035f), cornerRadius = radius, style = Stroke(width = 5.dp.toPx()))
                                                                                drawRoundRect(Color.White.copy(alpha = 0.22f), cornerRadius = radius, style = Stroke(width = 1.dp.toPx()))
                                                                            } else Modifier),
                                            verticalAlignment = Alignment.CenterVertically
                                        ) {
                                            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                                Text(profile.displayServerTitle(), color = Color.White, style = MaterialTheme.typography.titleMedium, fontWeight = if (active) FontWeight.Bold else FontWeight.SemiBold)
                                                CompactServerMeta(profile)
                                                profile.description?.takeIf { it.isNotBlank() && it != profile.name }?.let {
                                                    Text(it, color = Muted, style = MaterialTheme.typography.labelSmall)
                                                }
                                                if (isConnected && profile.identity == connectedProfileIdentity) {
                                                    Text(
                                                        "ПОДКЛЮЧЕНО",
                                                        color = Color(0xFF72E6A2),
                                                        fontWeight = FontWeight.Bold,
                                                        style = MaterialTheme.typography.labelSmall,
                                                        maxLines = 1
                                                    )
                                                } else if (pending) {
                                                    Text("ПОДКЛЮЧЕНИЕ…", color = Accent, style = MaterialTheme.typography.labelSmall)
                                                }
                                            }
                                            HomePingAction(pingResults[profile.identity], profile.identity in pingActiveIdentities, manualPingRequest == 0) {
                                                requestHomePing(setOf(profile.identity), url)
                                            }
                                        }
                                            }
                                        }
            }
            val header: @Composable (Boolean) -> Unit = { includeRows ->
                    Card(
                        modifier = Modifier.fillMaxWidth(),
                        shape = if (!includeRows && expanded && logicalRows.isNotEmpty()) HomeSectionTopShape else RoundedCornerShape(13.dp),
                        colors = CardDefaults.cardColors(containerColor = Color(0xFF17243A)),
                        border = androidx.compose.foundation.BorderStroke(1.dp, Color(0xFF2A3953))
                    ) {
                        Column(Modifier.padding(horizontal = 10.dp, vertical = 7.dp), verticalArrangement = Arrangement.spacedBy(5.dp)) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Row(
                                    Modifier.weight(1f).combinedClickable(
                                        onClick = { setExpandedSubscription(if (expanded) null else url) },
                                        onLongClick = { homePendingDeleteSubscription = url }
                                    ).padding(vertical = 5.dp),
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Icon(if (expanded) Icons.Default.ExpandLess else Icons.Default.ExpandMore, "Свернуть или раскрыть подписку", tint = Accent, modifier = Modifier.size(19.dp))
                                    Spacer(Modifier.width(5.dp))
                                    Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(1.dp)) {
                                        Text(displaySubscriptionTitle, color = Color.White, fontWeight = FontWeight.SemiBold, style = MaterialTheme.typography.bodySmall)
                                        val activeInSource = sourceProfiles.any { it.identity == connectedProfileIdentity && isConnected }
                                        val sourceFeedback = when {
                                            url in refreshingSubscriptionUrls -> " · Обновление…"
                                            manualPingRequest != 0 && manualPingSource == url -> " · Проверка…"
                                            activeInSource -> " · Подключено"
                                            else -> ""
                                        }
                                        Text("${logicalTotal} записей$sourceFeedback",
                                            color = if (activeInSource) Color(0xFF72E6A2) else Muted, style = MaterialTheme.typography.labelSmall)
                                    }
                                }
                                SubscriptionToolbarIcon(
                                    icon = if (url in homeSubscriptionSearchOpen) Icons.Default.Close else Icons.Default.Search,
                                    description = if (url in homeSubscriptionSearchOpen) "Скрыть поиск" else "Поиск серверов",
                                    selected = url in homeSubscriptionSearchOpen,
                                    onClick = {
                                        if (!expanded) setExpandedSubscription(url)
                                        homeSubscriptionSearchOpen = if (url in homeSubscriptionSearchOpen && expanded) {
                                            homeSubscriptionSearch = homeSubscriptionSearch - url
                                            homeSubscriptionSearchOpen - url
                                        } else homeSubscriptionSearchOpen + url
                                    }
                                )
                                SubscriptionToolbarIcon(
                                    icon = Icons.Default.Refresh,
                                    description = "Обновить подписку",
                                    enabled = url !in refreshingSubscriptionUrls,
                                    running = url in refreshingSubscriptionUrls,
                                    onClick = { refreshHomeSubscription(url) }
                                )
                                SubscriptionToolbarIcon(
                                    icon = Icons.Default.Speed,
                                    description = "Проверить пинг этой подписки",
                                    enabled = sourceProfiles.isNotEmpty() && manualPingRequest == 0,
                                    running = manualPingRequest != 0 && manualPingSource == url,
                                    onClick = {
                                        requestHomePing(selectableSubscriptionProfiles(fullPresentation).mapTo(mutableSetOf()) { it.identity }, url)
                                    }
                                )
                                Box {
                                    SubscriptionToolbarIcon(
                                        icon = Icons.Default.MoreVert,
                                        description = "Настройки подписки",
                                        selected = subscriptionMenuFor == url,
                                        onClick = { subscriptionMenuFor = url }
                                    )
                                    DropdownMenu(
                                        expanded = subscriptionMenuFor == url,
                                        onDismissRequest = { subscriptionMenuFor = null },
                                        modifier = Modifier.widthIn(min = 208.dp, max = 260.dp)
                                    ) {
                                        DropdownMenuItem(
                                            text = { Text("Переименовать") },
                                            leadingIcon = { Icon(Icons.Default.Edit, null) },
                                            onClick = {
                                                editingSubscriptionUrl = url
                                                editingSubscriptionTitle = subscriptionPrefs.getString("custom_title_$subscriptionKey", "").orEmpty()
                                                subscriptionMenuFor = null
                                            }
                                        )
                                        if (url.startsWith("https://", true)) {
                                            DropdownMenuItem(
                                                text = { Text("Автообновление") },
                                                leadingIcon = { Icon(Icons.Default.Autorenew, null) },
                                                trailingIcon = { Icon(Icons.Default.ChevronRight, null) },
                                                onClick = {
                                                    subscriptionMenuFor = null
                                                    subscriptionAutoSettingsUrl = url
                                                }
                                            )
                                        }
                                        DropdownMenuItem(
                                            text = { Text("Диагностика") },
                                            leadingIcon = { Icon(Icons.Default.BugReport, null) },
                                            trailingIcon = { Icon(Icons.Default.ChevronRight, null) },
                                            onClick = {
                                                subscriptionMenuFor = null
                                                subscriptionDiagnosticsUrl = url
                                            }
                                        )
                                        HorizontalDivider()
                                        DropdownMenuItem(
                                            text = { Text("Удалить подписку", color = Color(0xFFFF9A9A)) },
                                            leadingIcon = { Icon(Icons.Default.Delete, null, tint = Color(0xFFFF9A9A)) },
                                            onClick = {
                                                homePendingDeleteSubscription = url
                                                subscriptionMenuFor = null
                                            }
                                        )
                                    }
                                }
                            }
                            if (expanded) {
                                Column(
                                    Modifier.fillMaxWidth().padding(start = 25.dp, end = 5.dp, bottom = 1.dp),
                                    verticalArrangement = Arrangement.spacedBy(2.dp)
                                ) {
                                val usedBytes = prepared.usedBytes
                                val updatedLabel = prepared.updatedLabel
                                val trafficLabel = prepared.trafficLabel
                                val expiryLabel = prepared.expiryLabel
                                val autoRefreshHours = prepared.long("interval_hours") ?: 6L
                                val autoRefreshEnabled = prepared.boolean("auto_refresh", true)
                                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                                    Column(Modifier.weight(1f)) {
                                        Text("Трафик: $trafficLabel", color = Muted, style = MaterialTheme.typography.labelSmall)
                                        Text("До: $expiryLabel", color = Muted, style = MaterialTheme.typography.labelSmall)
                                    }
                                    TextButton(onClick = {
                                        subscriptionDetailsOpen = if (url in subscriptionDetailsOpen) subscriptionDetailsOpen - url else subscriptionDetailsOpen + url
                                    }, contentPadding = PaddingValues(horizontal = 4.dp)) {
                                        Text(if (url in subscriptionDetailsOpen) "Скрыть" else "Подробнее", style = MaterialTheme.typography.labelSmall)
                                    }
                                }
                                if (url in subscriptionDetailsOpen) {
                                    Text("Обновлено: $updatedLabel · Авто: ${if (autoRefreshEnabled) "каждые $autoRefreshHours ч" else "выкл"}",
                                        color = Muted, style = MaterialTheme.typography.labelSmall)
                                    Text("TCP — доступность порта; URLTest — ответ через сервер.", color = Muted, style = MaterialTheme.typography.labelSmall)
                                }
                                val nowSeconds = System.currentTimeMillis() / 1000L
                                val secondsToExpire = subscriptionExpiresAt?.minus(nowSeconds)
                                val expiryNoticeActive = subscriptionSubExpireEnabled && secondsToExpire != null &&
                                    secondsToExpire <= 3L * 24L * 60L * 60L
                                if (expiryNoticeActive) {
                                    val expired = secondsToExpire!! <= 0L
                                    val days = kotlin.math.ceil(secondsToExpire!!.coerceAtLeast(0L) / 86400.0).toInt()
                                    Text(
                                        if (expired) "Подписка закончилась!" else "Подписка заканчивается через $days дн.",
                                        color = Color(0xFFFF9A9A),
                                        style = MaterialTheme.typography.labelSmall,
                                        fontWeight = FontWeight.Bold
                                    )
                                    val renewLink = subscriptionSubExpireLink ?: subscriptionRenewUrl
                                    if (renewLink != null) {
                                        TextButton(onClick = {
                                            runCatching { context.startActivity(Intent(Intent.ACTION_VIEW, android.net.Uri.parse(renewLink))) }
                                                .onFailure { Toast.makeText(context, "Не удалось открыть страницу продления", Toast.LENGTH_LONG).show() }
                                        }) { Text("Продлить") }
                                    }
                                }
                                if (!expiryNoticeActive && subscriptionSubInfoText != null) {
                                    val infoColor = when (subscriptionSubInfoColor) {
                                        "red" -> Color(0xFFFF8B8B)
                                        "green" -> Color(0xFF75D9A5)
                                        else -> Color(0xFF8DBBFF)
                                    }
                                    Text(subscriptionSubInfoText, color = infoColor, style = MaterialTheme.typography.bodySmall)
                                    if (subscriptionSubInfoButtonText != null && subscriptionSubInfoButtonLink != null) {
                                        TextButton(onClick = {
                                            runCatching { context.startActivity(Intent(Intent.ACTION_VIEW, android.net.Uri.parse(subscriptionSubInfoButtonLink))) }
                                                .onFailure { Toast.makeText(context, "Не удалось открыть ссылку провайдера", Toast.LENGTH_LONG).show() }
                                        }) { Text(subscriptionSubInfoButtonText) }
                                    }
                                }
                                subscriptionDeviceLimitMessage?.let {
                                    Text(it, color = Color(0xFFFF9A9A), style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.Bold)
                                }
                                if (subscriptionDescription != null) {
                                    Text(subscriptionDescription, color = Muted, style = MaterialTheme.typography.bodySmall)
                                }
                                if (subscriptionExpiresAt != null && subscriptionExpiresAt > 0L && subscriptionExpiresAt * 1000L <= System.currentTimeMillis()) {
                                    val paymentUrl = subscriptionRenewUrl ?: subscriptionWebPageUrl ?: subscriptionSupportUrl
                                    Text("Срок подписки истёк", color = Color(0xFFFF9A9A), style = MaterialTheme.typography.labelSmall)
                                    if (paymentUrl != null) {
                                        TextButton(onClick = {
                                            runCatching { context.startActivity(Intent(Intent.ACTION_VIEW, android.net.Uri.parse(paymentUrl))) }
                                                .onFailure { Toast.makeText(context, "Не удалось открыть страницу продления", Toast.LENGTH_LONG).show() }
                                        }) { Text("Продлить / оплатить") }
                                    } else {
                                        Text("Ссылка на оплату не предоставлена провайдером", color = Muted, style = MaterialTheme.typography.labelSmall)
                                    }
                                }
                                if (subscriptionTotal != null && subscriptionTotal > 0L) {
                                    LinearProgressIndicator(
                                        progress = { (usedBytes.toFloat() / subscriptionTotal.toFloat()).coerceIn(0f, 1f) },
                                        modifier = Modifier.fillMaxWidth().height(3.dp)
                                    )
                                }
                                }
                            }
                            if (expanded) {
                                Column(
                                    modifier = Modifier.fillMaxWidth(),
                                    verticalArrangement = Arrangement.spacedBy(5.dp)
                                ) {
                                    if (url in homeSubscriptionSearchOpen) {
                                        OutlinedTextField(
                                            value = subscriptionSearchQuery,
                                            onValueChange = { value ->
                                                homeSubscriptionSearch = homeSubscriptionSearch + (url to value.take(100))
                                            },
                                            modifier = Modifier.fillMaxWidth().padding(start = 24.dp, end = 4.dp, top = 4.dp),
                                            singleLine = true,
                                            placeholder = { Text("Найти сервер…") },
                                            leadingIcon = { Icon(Icons.Default.Search, contentDescription = null) },
                                            trailingIcon = {
                                                if (subscriptionSearchQuery.isNotBlank()) {
                                                    IconButton(onClick = {
                                                        homeSubscriptionSearch = homeSubscriptionSearch + (url to "")
                                                    }) {
                                                        Icon(Icons.Default.Close, contentDescription = "Очистить поиск")
                                                    }
                                                }
                                            }
                                        )
                                    }
                                    Row(
                                        modifier = Modifier.fillMaxWidth().padding(start = 24.dp, end = 4.dp),
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        if (!showGroups && subscriptionGroups.isNotEmpty()) {
                                            // Diagnostic mode is visible only while it is actually enabled.
                                            Row(Modifier.weight(1f).clip(RoundedCornerShape(8.dp))
                                                .clickable { flatHomeUrls = flatHomeUrls - url }
                                                .padding(vertical = 5.dp), verticalAlignment = Alignment.CenterVertically) {
                                                Text("Узлы: ${logicalRows.size} · Назад", color = Accent, style = MaterialTheme.typography.labelSmall)
                                            }
                                        } else if (subscriptionSearchQuery.isNotBlank()) {
                                            Text("Найдено: ${logicalRows.size} из $logicalTotal",
                                                color = Muted, style = MaterialTheme.typography.labelSmall, modifier = Modifier.weight(1f))
                                        } else Spacer(Modifier.weight(1f))
                                        ServerSortMenu(sortMode, compact = true) { next ->
                                            homeSubscriptionSort = homeSubscriptionSort + (url to next)
                                            homeLayoutPrefs.edit().putInt("sort_$subscriptionKey", next).apply()
                                        }
                                    }
                                    if (includeRows) {
                                        LazyColumn(
                                            modifier = Modifier.fillMaxWidth().heightIn(max = 420.dp),
                                            verticalArrangement = Arrangement.spacedBy(2.dp),
                                            contentPadding = PaddingValues(vertical = 6.dp)
                                        ) {
                                            items(logicalRows, key = { it.key }, contentType = { "server" }) { row ->
                                                rowContent(row)
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
            }
            HomeScrollSection(
                id = "subscription:$subscriptionKey",
                rowKeys = remember(expanded, logicalRows) { if (expanded) logicalRows.map { it.key } else emptyList() },
                header = header,
                rowContent = { index -> rowContent(logicalRows[index]) },
                horizontalPadding = 10.dp,
                verticalPadding = 6.dp
            )
        }
    }

    val standaloneSection = if (standaloneHomeProfiles.isNotEmpty()) {
        val rowContent: @Composable (VpnProfile) -> Unit = { profile ->
                                val active = profile.identity == selectedKey
                                Row(Modifier.fillMaxWidth().then(if (active) Modifier.border(1.dp, Color.White.copy(alpha = 0.22f), RoundedCornerShape(12.dp)) else Modifier)
                                    .clickable {
                                        subscriptionSelectionExecutor.execute {
                                            val saved = runCatching { store.select(profile) }
                                            Handler(Looper.getMainLooper()).post {
                                                saved.onSuccess {
                                                    selectedKey = profile.identity
                                                    setExpandedSubscription(null, cancelAuto = false)
                                                    subscriptionPrefs.edit().remove("home_last_selected_subscription")
                                                        .remove("home_expanded_subscription")
                                                        .putBoolean("home_all_subscriptions_collapsed", true).apply()
                                                    onSelectServer(profile)
                                                }.onFailure { pingStatus = "Не удалось выбрать сервер: ${it.message}" }
                                            }
                                        }
                                    }.padding(horizontal = 6.dp, vertical = 7.dp),
                                    verticalAlignment = Alignment.CenterVertically) {
                                    Column(Modifier.weight(1f)) {
                                        Text(profile.displayServerTitle(), color = Color.White, style = MaterialTheme.typography.titleSmall, fontWeight = if (active) FontWeight.Bold else FontWeight.Medium)
                                        CompactServerMeta(profile)
                                        if (isConnected && connectedProfileIdentity == profile.identity) Text("ПОДКЛЮЧЕНО", color = Color(0xFF72E6A2), style = MaterialTheme.typography.labelSmall)
                                    }
                                    HomePingAction(pingResults[profile.identity], profile.identity in pingActiveIdentities, manualPingRequest == 0) {
                                        requestHomePing(setOf(profile.identity))
                                    }
                                }
        }
        val header: @Composable (Boolean) -> Unit = { includeRows ->
            Card(
                modifier = Modifier.fillMaxWidth(),
                shape = if (!includeRows && standaloneExpanded && standaloneHomeProfiles.isNotEmpty()) HomeSectionTopShape else RoundedCornerShape(13.dp),
                colors = CardDefaults.cardColors(containerColor = Color(0xFF17243A))
            ) {
                Column(Modifier.padding(9.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Row(Modifier.weight(1f).clickable { standaloneExpanded = !standaloneExpanded }.padding(vertical = 7.dp),
                            verticalAlignment = Alignment.CenterVertically) {
                            Icon(if (standaloneExpanded) Icons.Default.ExpandLess else Icons.Default.ExpandMore, "Локальные серверы", tint = Accent, modifier = Modifier.size(19.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("Отдельные серверы · ${standaloneHomeProfiles.size}", fontWeight = FontWeight.SemiBold, color = Color.White, style = MaterialTheme.typography.bodySmall)
                        }
                        IconButton(
                            onClick = { requestHomePing(standaloneHomeProfiles.mapTo(mutableSetOf()) { it.identity }) },
                            enabled = manualPingRequest == 0,
                            modifier = Modifier.size(36.dp)
                        ) { Icon(Icons.Default.Speed, "Проверить отдельные серверы", tint = Accent, modifier = Modifier.size(18.dp)) }
                    }
                    if (standaloneExpanded && includeRows) {
                        LazyColumn(
                            modifier = Modifier.fillMaxWidth().heightIn(max = 320.dp),
                            verticalArrangement = Arrangement.spacedBy(2.dp)
                        ) {
                            items(standaloneHomeProfiles, key = { it.identity }) { profile ->
                                rowContent(profile)
                            }
                        }
                    }
                }
            }
        }
        HomeScrollSection(
            id = "standalone",
            rowKeys = remember(standaloneExpanded, standaloneHomeProfiles) { if (standaloneExpanded) standaloneHomeProfiles.map { it.identity } else emptyList() },
            header = header,
            rowContent = { index -> rowContent(standaloneHomeProfiles[index]) },
            horizontalPadding = 9.dp,
            verticalPadding = 3.dp
        )
    } else null

    HomeScrollLayout(
        modifier = modifier,
        separate = separateSubscriptionScroll,
        top = homeTop,
        subscriptions = sections,
        standalone = standaloneSection
    )

        }
    }

                if (showSubscriptionLinkDialog) {
                    androidx.compose.ui.window.Dialog(
                        onDismissRequest = { showSubscriptionLinkDialog = false }
                    ) {
                        Surface(
                            modifier = Modifier.fillMaxWidth().widthIn(max = 340.dp),
                            shape = RoundedCornerShape(20.dp),
                            color = Color(0xFF101A2D),
                            border = androidx.compose.foundation.BorderStroke(1.dp, Color(0xFF354563)),
                            shadowElevation = 16.dp
                        ) {
                            Column(
                                Modifier.padding(16.dp),
                                verticalArrangement = Arrangement.spacedBy(12.dp)
                            ) {
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Text("Добавить подписку", color = Color.White, fontWeight = FontWeight.Bold, fontSize = 18.sp, modifier = Modifier.weight(1f))
                                    IconButton(onClick = { showSubscriptionLinkDialog = false }) {
                                        Icon(Icons.Default.Close, contentDescription = "Закрыть", tint = Muted)
                                    }
                                }
                                OutlinedTextField(
                                    value = subscriptionLinkInput,
                                    onValueChange = { subscriptionLinkInput = it },
                                    modifier = Modifier.fillMaxWidth(),
                                    minLines = 2,
                                    maxLines = 5,
                                    label = { Text("Ссылка или конфигурация") },
                                    placeholder = { Text("https://… или vless://… / JSON / Base64") },
                                    isError = subscriptionImportMessage != null
                                )
                                subscriptionImportMessage?.let { error ->
                                    Text(error, color = Color(0xFFFF9A9A), fontSize = 12.sp)
                                }
                                Row(
                                    Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                                ) {
                                    OutlinedButton(
                                        onClick = {
                                            subscriptionLinkInput = homeClipboard.getText()?.text.orEmpty()
                                        },
                                        modifier = Modifier.weight(1f)
                                    ) {
                                        Icon(Icons.Default.ContentPaste, null, modifier = Modifier.size(16.dp))
                                        Spacer(Modifier.width(5.dp))
                                        Text("Вставить")
                                    }
                                    Button(
                                        onClick = {
                                            val rawSource = subscriptionLinkInput.trim()
                                            if (rawSource.isNotBlank() && !subscriptionImportLoading) {
                                                subscriptionImportLoading = true
                                                subscriptionImportMessage = "Импортирую профиль или подписку…"
                                                val importStartedAt = SystemClock.elapsedRealtime()
                                                val importDiagnostics = DiagnosticsStore(context)
                                                var normalizedSourceForUi = ""
                                                importDiagnostics.add("HOME_IMPORT start build=${BuildConfig.CI_RUN_NUMBER}")

                                                Thread({
                                                    val result = runCatching {
                                                        val source = VpnSubscriptionParser.normalizeImportSource(rawSource)
                                                        val importGeneration = if (source.startsWith("https://", true)) com.vento.vpn.platform.SubscriptionMutationLock.generation(subscriptionPrefs, source) else null
                                                        normalizedSourceForUi = source
                                                        val loadStartedAt = SystemClock.elapsedRealtime()
                                                        val download = if (source.startsWith("https://", true)) {
                                                            SubscriptionRequestIdentity.load(context, source)
                                                        } else null
                                                        val fetched = download?.fetched
                                                        if (download != null) {
                                                            importDiagnostics.add("HOME_IMPORT formats=${download.counts}")
                                                            importDiagnostics.add("HOME_IMPORT fetch status=${download.fetched.httpStatusCode} bytes=${download.fetched.responseBytes} format=${download.fetched.responseFormat} detected_uris=${download.fetched.detectedUriCount}")
                                                        }
                                                        val payload = fetched?.payload ?: source
                                                        VpnSubscriptionParser.diagnosticLayers(payload).forEach { layer ->
                                                            importDiagnostics.add("HOME_IMPORT decode $layer")
                                                        }
                                                        val parsedSubscription = download?.parsed ?: SubscriptionImportPipeline.parseDetailed(payload, source, SubscriptionRequestIdentity.headers(context))
                                                        val entries = parsedSubscription.entries
                                                        importDiagnostics.add("HOME_IMPORT load_parse_ms=${SystemClock.elapsedRealtime() - loadStartedAt} parsed_profiles=${entries.size} unique_identities=${entries.map { it.second.identity }.distinct().size} groups=${parsedSubscription.groups.size}")
                                                        if (parsedSubscription.skippedTypes.isNotEmpty()) importDiagnostics.add("HOME_IMPORT skipped_categories=${parsedSubscription.skippedTypes.size} types=${VpnSubscriptionParser.diagnosticSkippedSummary(parsedSubscription.skippedTypes)}")
                                                        require(entries.isNotEmpty()) { "В источнике не найдено поддерживаемых профилей" }
                                                    synchronized(com.vento.vpn.platform.SubscriptionMutationLock.lock) {
                                                        check(importGeneration == null || importGeneration == com.vento.vpn.platform.SubscriptionMutationLock.generation(subscriptionPrefs, source)) { "Подписка удалена во время импорта" }
                                                        val liveUrls = subscriptionPrefs.getStringSet("urls", emptySet()).orEmpty().sorted()
                                                        val savedProfiles = store.saveAllAndGetProfiles(entries)
                                                            val isRemoteSubscription = fetched != null
                                                            val localGroupSource = "vento-file://${source.hashCode()}"
                                                            val isGroupedLocalConfig = !isRemoteSubscription && parsedSubscription.groups.any { it.type != "xray-config:single" }
                                                            val storedSource = when {
                                                                isRemoteSubscription -> source
                                                                isGroupedLocalConfig -> localGroupSource
                                                                else -> null
                                                            }
                                                            val nextSubscriptions = when {
                                                                isRemoteSubscription -> (liveUrls + source).distinct().sorted()
                                                                isGroupedLocalConfig -> (liveUrls + localGroupSource).distinct().sorted()
                                                                else -> liveUrls
                                                            }
                                                            if (storedSource != null) {
                                                                val key = com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, storedSource)
                                                                val previousIds = subscriptionPrefs.getStringSet("profiles_$key", emptySet()).orEmpty()
                                                                val newIds = entries.mapTo(mutableSetOf()) { it.second.identity }
                                                                importDiagnostics.add("HOME_IMPORT source_membership parsed=${entries.size} unique=${newIds.size} previous=${previousIds.size}")
                                                                val otherIds = subscriptionPrefs.getStringSet("urls", emptySet()).orEmpty()
                                                                    .asSequence().filterNot { it == storedSource }
                                                                    .flatMap { otherUrl -> subscriptionPrefs.getStringSet("profiles_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, otherUrl)}", emptySet()).orEmpty().asSequence() }
                                                                    .toSet()
                                                                val obsoleteIds = previousIds - newIds - otherIds
                                                                val editor = subscriptionPrefs.edit()
                                                                    .putStringSet("profiles_$key", newIds)
                                                            .putString("provider_order_$key", com.vento.vpn.core.profile.encodeProviderOrder(entries, parsedSubscription.providerOrder))
                            .putInt("provider_sort_$key", fetched?.providerSortMode ?: providerSortMode(parsedSubscription.metadata["subscriptions-sort-type"]) ?: 0)
                                                            .putString("profile_names_$key", encodeSubscriptionProfileNames(entries))
                                                            .putString("client_counts_$key", download?.counts)
                                                            .putString("client_winner_$key", download?.winner)
                                                                    .putString("groups_$key", SingBoxConfigImporter.encodeGroups(parsedSubscription.groups))
                            .putInt("presentation_schema_$key", SUBSCRIPTION_PRESENTATION_SCHEMA)
                                                                    .putString("runtime_policy_$key", parsedSubscription.runtimePolicy ?: "")
                                                                    .putStringSet("urls", nextSubscriptions.toSet())
                                                                    .putLong("updated_$key", fetched?.fetchedAtEpochMillis ?: System.currentTimeMillis())
                                                                if (isGroupedLocalConfig) {
                                                                    editor.putString("title_$key", parsedSubscription.groups.first().name)
                                                                        .putBoolean("local_group_$key", true)
                                                                        .putBoolean("auto_refresh_$key", false)
                                                                }
                                                                fetched?.uploadBytes?.let { editor.putLong("upload_$key", it) } ?: editor.remove("upload_$key")
                                                                fetched?.downloadBytes?.let { editor.putLong("download_$key", it) } ?: editor.remove("download_$key")
                                                                fetched?.totalBytes?.let { editor.putLong("total_$key", it) } ?: editor.remove("total_$key")
                                                                fetched?.expiresAtEpochSeconds?.let { editor.putLong("expire_$key", it) } ?: editor.remove("expire_$key")
                                                                fetched?.title?.let { editor.putString("title_$key", it) }
                                                                fetched?.description?.let { editor.putString("description_$key", it) } ?: editor.remove("description_$key")
                                                                fetched?.supportUrl?.let { editor.putString("support_$key", it) } ?: editor.remove("support_$key")
                                                                fetched?.webPageUrl?.let { editor.putString("webpage_$key", it) } ?: editor.remove("webpage_$key")
                                                                fetched?.renewUrl?.let { editor.putString("renew_$key", it) } ?: editor.remove("renew_$key")
                                                                fetched?.subExpireEnabled?.let { editor.putBoolean("sub_expire_$key", it) } ?: editor.remove("sub_expire_$key")
                                                                fetched?.subExpireButtonLink?.let { editor.putString("sub_expire_link_$key", it) } ?: editor.remove("sub_expire_link_$key")
                                                                fetched?.subInfoText?.let { editor.putString("sub_info_text_$key", it) } ?: editor.remove("sub_info_text_$key")
                                                                fetched?.subInfoColor?.let { editor.putString("sub_info_color_$key", it) } ?: editor.remove("sub_info_color_$key")
                                                                fetched?.subInfoButtonText?.let { editor.putString("sub_info_button_text_$key", it) } ?: editor.remove("sub_info_button_text_$key")
                                                                fetched?.subInfoButtonLink?.let { editor.putString("sub_info_button_link_$key", it) } ?: editor.remove("sub_info_button_link_$key")
                                                                fetched?.deviceLimitMessage?.let { editor.putString("device_limit_message_$key", it) } ?: editor.remove("device_limit_message_$key")
                                                                if (isRemoteSubscription) {
                                                                    editor.putBoolean("auto_refresh_$key", true)
                                                                    val providerInterval = fetched?.updateIntervalHours
                                                                    if (providerInterval != null) {
                                                                        editor.putLong("provider_interval_hours_$key", providerInterval)
                                                                        if (!subscriptionPrefs.contains("custom_interval_hours_$key")) editor.putLong("interval_hours_$key", providerInterval)
                                                                    } else if (!subscriptionPrefs.contains("interval_hours_$key")) {
                                                                        editor.putLong("interval_hours_$key", 6L)
                                                                    }
                                                                }
                                                                check(editor.commit()) { "Не удалось сохранить источник профилей" }
                                                                if (obsoleteIds.isNotEmpty()) {
                                                                    store.removeAll(profilesToRemoveAfterSubscriptionRefresh(savedProfiles, obsoleteIds, newIds, otherIds))
                                                                }
                                                                if (isRemoteSubscription) com.vento.vpn.platform.SubscriptionAutoRefresh.schedule(context, source, fetched?.updateIntervalHours)
                                                            }
                                                            val currentProfiles = if (storedSource != null) store.profiles() else savedProfiles
                                                            Triple(nextSubscriptions, currentProfiles, store.selected()?.identity)
                                                    }
                                                    }
                                                    Handler(Looper.getMainLooper()).post {
                                                        importDiagnostics.add("HOME_IMPORT worker_total_ms=${SystemClock.elapsedRealtime() - importStartedAt}")
                                                        subscriptionImportLoading = false
                                                        result.onSuccess { imported ->
                                                            val source = normalizedSourceForUi
                                                            val expandedSource = when {
                                                                source.startsWith("https://", true) -> source
                                                                subscriptionPrefs.getBoolean("local_group_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, "vento-file://${source.hashCode()}")}", false) -> "vento-file://${source.hashCode()}"
                                                                else -> null
                                                            }
                                                            val importedSourceCount = expandedSource?.let { importedUrl ->
                                                                subscriptionPrefs.getStringSet("profiles_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, importedUrl)}", emptySet()).orEmpty().size
                                                            } ?: imported.second.size
                                                            importDiagnostics.add("HOME_IMPORT ui_applied total_store_profiles=${imported.second.size} source_profiles=${importedSourceCount}")
                                                            subscriptionUrls = imported.first
                                                            profiles = imported.second
                                                            selectedKey = imported.third
                                                            pingStatus = "Импортировано серверов: ${importedSourceCount}"
                                                            if (expandedSource != null) setExpandedSubscription(expandedSource, cancelAuto = false)
                                                            if (source.startsWith("https://", true)) {
                                                                subscriptionPrefs.edit().putBoolean("initial_ping_pending_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, source)}", true).apply()
                                                            }
                                                            subscriptionLinkInput = ""
                                                            subscriptionImportMessage = null
                                                            showSubscriptionLinkDialog = false
                                                            refreshProfilesRequest++
                                                        }.onFailure { error ->
                                                            val deviceLimit = error.message?.let { it.contains("лимит устройств", true) || (it.contains("максимальн", true) && it.contains("устройств", true)) } == true
                                                            importDiagnostics.add("HOME_IMPORT failed type=${error.javaClass.simpleName} reason=${if (deviceLimit) "device_limit" else "other"} total_ms=${SystemClock.elapsedRealtime() - importStartedAt}")
                                                            subscriptionImportMessage = error.message ?: "Не удалось импортировать источник"
                                                        }
                                                    }
                                                }, "Vento-home-profile-import").apply { isDaemon = true }.start()
                                            }
                                        },
                                        enabled = subscriptionLinkInput.isNotBlank() && !subscriptionImportLoading,
                                        modifier = Modifier.weight(1f)
                                    ) { Text(if (subscriptionImportLoading) "Импорт…" else "Добавить") }
                                }
                            }
                        }
                    }
                }

    subscriptionAutoSettingsUrl?.let { url ->
        val key = remember(url) { com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url) }
        val initialEnabled = remember(url) { subscriptionPrefs.getBoolean("auto_refresh_$key", true) }
        val initialHours = remember(url) { subscriptionPrefs.getLong("interval_hours_$key", 6L).coerceAtLeast(1L) }
        val initialCustom = remember(url) { subscriptionPrefs.getBoolean("custom_interval_hours_$key", false) }
        val providerHours = remember(url) { subscriptionPrefs.getLong("provider_interval_hours_$key", 0L) }
        SubscriptionAutoRefreshDialog(
            initialEnabled = initialEnabled,
            initialHours = initialHours,
            initialCustom = initialCustom,
            providerHours = providerHours,
            onDismiss = { subscriptionAutoSettingsUrl = null },
            onApply = { enabled, hours, custom ->
                subscriptionAutoSettingsUrl = null
                subscriptionUiScope.launch {
                    val result = withContext(Dispatchers.IO) {
                        runCatching {
                            synchronized(com.vento.vpn.platform.SubscriptionMutationLock.lock) {
                                check(url in subscriptionPrefs.getStringSet("urls", emptySet()).orEmpty()) {
                                    "Подписка уже удалена"
                                }
                                check(subscriptionPrefs.edit()
                                    .putBoolean("auto_refresh_$key", enabled)
                                    .putBoolean("custom_interval_hours_$key", custom)
                                    .putLong("interval_hours_$key", hours).commit()) {
                                    "Не удалось сохранить автообновление"
                                }
                                com.vento.vpn.platform.SubscriptionAutoRefresh.schedule(context.applicationContext, url, hours)
                            }
                        }
                    }
                    subscriptionSettingsRevision++
                    result.onFailure { pingStatus = "Ошибка автообновления: ${it.message ?: "неизвестная ошибка"}" }
                }
            }
        )
    }

    subscriptionDiagnosticsUrl?.let { url ->
        val key = remember(url) { com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url) }
        val remote = url.startsWith("https://", true)
        val snapshot = homeSubscriptionProfiles[url].orEmpty()
        val mode = if (remote) remember(url, refreshProfilesRequest) { SubscriptionRequestIdentity.sourceMode(context, url) } else null
        val modeLabel = if (remote) SubscriptionRequestIdentity.sourceOptions().firstOrNull { it.value == mode }?.label else null
        val summary = subscriptionPrefs.getString("client_counts_$key", null)
        val hasGroups = sourcePresentations[url]?.groups?.isNotEmpty() == true
        val physicalMode = url in flatHomeUrls
        AlertDialog(
            onDismissRequest = { subscriptionDiagnosticsUrl = null },
            title = { Text("Диагностика подписки") },
            text = {
                Column(Modifier.heightIn(max = 360.dp).verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(3.dp)) {
                    if (modeLabel != null || !summary.isNullOrBlank()) {
                        modeLabel?.let { Text("Формат: $it", color = Muted, style = MaterialTheme.typography.bodySmall) }
                        summary?.takeIf { it.isNotBlank() }?.let {
                            Text(it, color = Muted, style = MaterialTheme.typography.labelSmall)
                        }
                        HorizontalDivider(Modifier.padding(vertical = 5.dp))
                    }
                    if (remote) {
                        SubscriptionDiagnosticAction(Icons.Default.Language, "Формат подписки",
                            subtitle = "Формат данных · имя Vento",
                            enabled = url !in refreshingSubscriptionUrls) {
                            subscriptionDiagnosticsUrl = null
                            clientDialogUrl = url
                        }
                        SubscriptionDiagnosticAction(Icons.Default.CompareArrows, "Сравнить форматы",
                            subtitle = "Запросить форматы как Vento",
                            enabled = url !in refreshingSubscriptionUrls) {
                            subscriptionDiagnosticsUrl = null
                            refreshHomeSubscription(url, SubscriptionRequestIdentity.COMPARE)
                        }
                    }
                    if (hasGroups) {
                        SubscriptionDiagnosticAction(Icons.Default.List,
                            if (physicalMode) "Список провайдера" else "Физические узлы",
                            subtitle = if (physicalMode) "Вернуться к обычному виду" else "Показать служебные узлы для тестов") {
                            subscriptionDiagnosticsUrl = null
                            flatHomeUrls = if (physicalMode) flatHomeUrls - url else flatHomeUrls + url
                            setExpandedSubscription(url)
                        }
                    }
                    SubscriptionDiagnosticAction(Icons.Default.Http,
                        if (httpGetTestingFor == url) "HTTP GET: проверка…" else "HTTP GET напрямую",
                        subtitle = "Проверка ответа от адресов серверов",
                        enabled = httpGetTestingFor == null && snapshot.isNotEmpty()) {
                        subscriptionDiagnosticsUrl = null
                        requestHomeHttpGet(url, snapshot)
                    }
                    SubscriptionDiagnosticAction(Icons.Default.Storage, "Хранилище приложения",
                        subtitle = "Настройки Android") {
                        subscriptionDiagnosticsUrl = null
                        runCatching {
                            context.startActivity(Intent(android.provider.Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
                                data = android.net.Uri.parse("package:${context.packageName}")
                            })
                        }.onFailure {
                            Toast.makeText(context, "Не удалось открыть настройки хранилища", Toast.LENGTH_SHORT).show()
                        }
                    }
                }
            },
            confirmButton = { TextButton(onClick = { subscriptionDiagnosticsUrl = null }) { Text("Закрыть") } }
        )
    }

    clientDialogUrl?.let { url ->
        val options = SubscriptionRequestIdentity.sourceOptions().map { it.label to it.value }
        val mode = remember(url, refreshProfilesRequest) { SubscriptionRequestIdentity.sourceMode(context, url) }
        SubscriptionFormatDialog(
            options = options,
            currentMode = mode,
            updating = url in refreshingSubscriptionUrls,
            onDismiss = { clientDialogUrl = null },
            onApply = { selectedMode ->
                clientDialogUrl = null
                refreshHomeSubscription(url, selectedMode)
            }
        )
    }

    homePendingDeleteSubscription?.let { deleteUrl ->
        val deleteKey = com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, deleteUrl)
        val linkedIds = subscriptionPrefs.getStringSet("profiles_$deleteKey", emptySet()).orEmpty()
        val idsUsedElsewhere = subscriptionUrls.asSequence()
            .filterNot { it == deleteUrl }
            .flatMap { otherUrl ->
                subscriptionPrefs.getStringSet("profiles_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, otherUrl)}", emptySet()).orEmpty().asSequence()
            }.toSet()
        val profilesToRemove = profilesToRemoveAfterSubscriptionRefresh(profiles, linkedIds, emptySet(), idsUsedElsewhere)
        AlertDialog(
            onDismissRequest = { homePendingDeleteSubscription = null },
            title = { Text("Удалить подписку?") },
            text = {
                Text("Ссылка будет удалена. Также удалятся ${profilesToRemove.size} серверов, которые не используются другими подписками. Общие серверы останутся.")
            },
            confirmButton = {
                TextButton(
                    enabled = deleteUrl !in refreshingSubscriptionUrls,
                    onClick = {
                    if (deleteUrl in refreshingSubscriptionUrls) return@TextButton
                    homePendingDeleteSubscription = null
                    Thread({
                        val result = runCatching {
                            synchronized(com.vento.vpn.platform.SubscriptionMutationLock.lock) {
                            // Re-read ownership under the same lock used by refresh commits.
                            // The dialog snapshot may be stale if another subscription refreshed meanwhile.
                            val currentUrls = subscriptionPrefs.getStringSet("urls", emptySet()).orEmpty()
                            val currentDeleteKey = com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, deleteUrl)
                            val currentLinkedIds = subscriptionPrefs.getStringSet("profiles_$currentDeleteKey", emptySet()).orEmpty()
                            val currentOtherIds = currentUrls.asSequence().filterNot { it == deleteUrl }
                                .flatMap { otherUrl -> subscriptionPrefs.getStringSet("profiles_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, otherUrl)}", emptySet()).orEmpty().asSequence() }
                                .toSet()
                            val currentProfiles = store.profiles()
                            val currentProfilesToRemove = profilesToRemoveAfterSubscriptionRefresh(
                                currentProfiles, currentLinkedIds, emptySet(), currentOtherIds
                            )
                            val nextUrls = currentUrls.filterNot { it == deleteUrl }
                            val editor = subscriptionPrefs.edit()
                                .putStringSet("urls", nextUrls.toSet())
                            listOf(
                                "profiles_", "provider_order_", "provider_sort_", "presentation_schema_", "presentation_attempt_", "profile_names_", "client_counts_", "client_winner_", "client_mode_", "groups_", "runtime_policy_", "updated_", "upload_", "download_",
                                "total_", "expire_", "title_", "description_", "support_", "webpage_", "renew_",
                                "sub_expire_", "sub_expire_link_", "sub_info_text_", "sub_info_color_",
                                "sub_info_button_text_", "sub_info_button_link_", "device_limit_message_",
                                "provider_interval_hours_", "interval_hours_", "auto_refresh_", "custom_interval_hours_",
                                "local_group_", "initial_ping_pending_", "custom_title_", "selected_profile_"
                            ).forEach { prefix -> editor.remove(prefix + currentDeleteKey) }
                            if (subscriptionPrefs.getString("home_expanded_subscription", null) == deleteUrl) {
                                editor.putString("home_expanded_subscription", nextUrls.firstOrNull())
                            }
                            if (subscriptionPrefs.getString("home_last_selected_subscription", null) == deleteUrl) {
                                editor.remove("home_last_selected_subscription")
                            }
                            check(editor.commit())
                            com.vento.vpn.platform.SubscriptionMutationLock.invalidate(subscriptionPrefs, deleteUrl)
                            store.removeAll(currentProfilesToRemove)
                            com.vento.vpn.platform.SubscriptionAutoRefresh.cancel(context, deleteUrl)
                            nextUrls to (store.profiles() to store.selected()?.identity)
                            }
                        }
                        Handler(Looper.getMainLooper()).post {
                            result.onSuccess { updated ->
                                subscriptionUrls = updated.first
                                profiles = updated.second.first
                                selectedKey = updated.second.second
                                val currentExpanded = expandedHomeSubscription
                                expandedHomeSubscription = if (currentExpanded == deleteUrl || currentExpanded !in updated.first) {
                                    updated.first.firstOrNull()
                                } else currentExpanded
                                homeSubscriptionSearch = homeSubscriptionSearch - deleteUrl
                                homeSubscriptionSearchOpen = homeSubscriptionSearchOpen - deleteUrl
                                flatHomeUrls = flatHomeUrls - deleteUrl
                                subscriptionDetailsOpen = subscriptionDetailsOpen - deleteUrl
                                homeSubscriptionSort = homeSubscriptionSort - deleteUrl
                                refreshProfilesRequest++
                                pingStatus = "Подписка удалена"
                            }.onFailure { error ->
                                pingStatus = "Не удалось удалить подписку: ${error.message}"
                            }
                        }
                    }, "Vento-home-subscription-delete").start()
                }) { Text(if (deleteUrl in refreshingSubscriptionUrls) "Обновление…" else "Удалить", color = Color(0xFFFF9A9A)) }
            },
            dismissButton = {
                TextButton(onClick = { homePendingDeleteSubscription = null }) { Text("Отмена") }
            }
        )
    }

    editingSubscriptionUrl?.let { editUrl ->
        AlertDialog(
            onDismissRequest = { editingSubscriptionUrl = null },
            title = { Text("Название подписки") },
            text = {
                OutlinedTextField(
                    value = editingSubscriptionTitle,
                    onValueChange = { editingSubscriptionTitle = it.take(80) },
                    singleLine = true,
                    label = { Text("Своё название") },
                    placeholder = { Text("Например, Моя основная подписка") }
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    val key = com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, editUrl)
                    val value = editingSubscriptionTitle.trim()
                    if (value.isBlank()) subscriptionPrefs.edit().remove("custom_title_$key").apply()
                    else subscriptionPrefs.edit().putString("custom_title_$key", value).apply()
                    editingSubscriptionUrl = null
                    refreshProfilesRequest++
                }) { Text("Сохранить") }
            },
            dismissButton = {
                TextButton(onClick = { editingSubscriptionUrl = null }) { Text("Отмена") }
            }
        )
    }

}


@Composable
private fun HomeConnectionTimer(connected: Boolean, elapsedSeconds: () -> Long) {
    val elapsed = elapsedSeconds()
    val label = if (connected) "%02d:%02d:%02d".format(elapsed / 3600L, (elapsed % 3600L) / 60L, elapsed % 60L) else "—"
    Text("Время подключения: $label", color = Color(0xFFC5C9E6),
        style = MaterialTheme.typography.labelMedium, maxLines = 1)
}

@Composable
private fun PingQualityBars(value: String?) {
    val latency = pingLatencyMs(value)
    val level = pingBarLevel(value)
    val color = when (level) {
        4 -> Color(0xFF35D07F)
        3 -> Color(0xFFA8D93F)
        2 -> Color(0xFFFFC247)
        1 -> if ((latency != null && latency > 500L) || value?.startsWith("Ошибка", true) == true || value?.startsWith("Нет ответа", true) == true || value?.startsWith("—", true) == true) Color(0xFFEF5350) else Color(0xFFFF963B)
        else -> Color(0xFF718096)
    }
    PingBarsCanvas(level, color)
}

/** The same four 4 dp bars, but one draw node rather than a Row and four Boxes. */
@Composable
private fun PingBarsCanvas(level: Int, activeColor: Color, baseHeight: Int = 4) {
    Canvas(Modifier.size(width = 24.dp, height = 16.dp)) {
        val width = 4.dp.toPx()
        val step = 6.dp.toPx()
        val radius = width / 2f
        for (index in 0 until 4) {
            val height = (baseHeight + index * 3).dp.toPx()
            drawRoundRect(
                color = if (index < level) activeColor else Color(0xFF344258),
                topLeft = androidx.compose.ui.geometry.Offset(
                    if (layoutDirection == androidx.compose.ui.unit.LayoutDirection.Rtl) size.width - width - index * step else index * step,
                    size.height - height
                ),
                size = androidx.compose.ui.geometry.Size(width, height),
                cornerRadius = androidx.compose.ui.geometry.CornerRadius(radius, radius)
            )
        }
    }
}

@Composable
private fun ServerSortMenu(mode: Int, compact: Boolean = false, onSort: (Int) -> Unit) {
    val labels = listOf("Как у провайдера", "По имени", "По пингу")
    var open by remember { mutableStateOf(false) }
    Box {
        if (compact) {
            Row(Modifier.clip(RoundedCornerShape(8.dp)).clickable(onClickLabel = "Сортировка") { open = true }
                .heightIn(min = 34.dp).padding(horizontal = 6.dp),
                verticalAlignment = Alignment.CenterVertically) {
                Text(labels[mode.coerceIn(0, 2)], color = Accent, style = MaterialTheme.typography.labelSmall)
                Icon(Icons.Default.ArrowDropDown, "Сортировка", modifier = Modifier.size(16.dp))
            }
        } else {
            TextButton(onClick = { open = true }, contentPadding = PaddingValues(horizontal = 4.dp)) {
                Text(labels[mode.coerceIn(0, 2)], color = Accent, style = MaterialTheme.typography.labelSmall)
                Icon(Icons.Default.ArrowDropDown, "Сортировка", modifier = Modifier.size(16.dp))
            }
        }
        DropdownMenu(expanded = open, onDismissRequest = { open = false }) {
            labels.forEachIndexed { index, label ->
                DropdownMenuItem(
                    text = { Text(label) },
                    leadingIcon = if (index == mode) ({ Icon(Icons.Default.Check, null) }) else null,
                    onClick = { open = false; onSort(index) }
                )
            }
        }
    }
}

@Composable
private fun HomePingAction(value: String?, checking: Boolean, enabled: Boolean, onClick: () -> Unit) {
    Row(
        Modifier.heightIn(min = 40.dp).clip(RoundedCornerShape(8.dp))
            .clickable(enabled = enabled && !checking, onClickLabel = "Проверить пинг", onClick = onClick)
            .padding(horizontal = 5.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(4.dp)
    ) {
        // A fixed-size indicator avoids four animated layout changes per active row.
        PingQualityBars(value)
        Text(if (checking) "…" else pingDisplayLabel(value),
            color = if (checking) Accent else if (value == null) Muted else Color.White,
            style = MaterialTheme.typography.labelSmall)
    }
}

@Composable
private fun HomePingLiveBars() {
    // Static progress glyph; measurement count is the actual feedback.
    PingBarsCanvas(level = 4, activeColor = Color(0xFF35D07F), baseHeight = 5)
}

@Composable
fun ServersHub(
    modifier: Modifier,
    selectionRevision: Int,
    onBack: () -> Unit,
    onSelectServer: (VpnProfile) -> Unit,
    onAutoGroupSelected: (String, Set<String>) -> Unit
) {
    val context = LocalContext.current
    val store = remember { VpnProfileStore(context) }
    var profiles by remember { mutableStateOf(emptyList<VpnProfile>()) }
    val subscriptionPrefs = remember { context.getSharedPreferences("vento_subscriptions", Context.MODE_PRIVATE) }
    val browserPrefs = remember { context.getSharedPreferences("vento_home_layout", Context.MODE_PRIVATE) }
    var entries by remember { mutableStateOf(emptyList<ServerBrowserEntry>()) }
    var selectedSourceUrl by remember { mutableStateOf(subscriptionPrefs.getString("home_last_selected_subscription", null)) }
    var sourceFilter by rememberSaveable { mutableStateOf<String?>(null) }
    var sortMode by rememberSaveable { mutableStateOf(browserPrefs.getInt("all_servers_sort", 0).coerceIn(0, 2)) }
    fun loadEntries(loaded: List<VpnProfile>): List<ServerBrowserEntry> {
        val sources = subscriptionPrefs.getStringSet("urls", emptySet()).orEmpty().toList().sorted().map { url ->
            val key = com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)
            val title = subscriptionPrefs.getString("custom_title_$key", null)?.takeIf { it.isNotBlank() }
                ?: subscriptionPrefs.getString("title_$key", null)?.takeIf { it.isNotBlank() && !it.startsWith("http", true) && !it.startsWith("base64:", true) }
                ?: if (url.startsWith("https://", true)) url.substringAfter("://").substringBefore('/') else "Импортированный файл"
            ServerBrowserSource(key, url, title, subscriptionPrefs.getStringSet("profiles_$key", emptySet()).orEmpty(),
                subscriptionPrefs.getString("profile_names_$key", null), subscriptionPrefs.getString("provider_order_$key", null),
                subscriptionPrefs.getString("groups_$key", null))
        }
        return serverBrowserEntries(loaded, sources)
    }
    var selectedKey by remember { mutableStateOf<String?>(null) }
    var loading by remember { mutableStateOf(true) }
    var refreshRequest by remember { mutableStateOf(0) }
    val pingPrefs = remember { context.getSharedPreferences("vento_server_ping", Context.MODE_PRIVATE) }
    var results by remember { mutableStateOf<Map<String, String>>(emptyMap()) }
    var proxyResults by remember { mutableStateOf<Map<String, String>>(emptyMap()) }
    var httpsResults by remember { mutableStateOf<Map<String, String>>(emptyMap()) }
    var searchQuery by rememberSaveable { mutableStateOf("") }
    var selectedProtocolFilter by rememberSaveable { mutableStateOf("Все") }
    val sourceOptions = remember(entries) { entries.distinctBy { it.sourceId }.map { it.sourceId to it.sourceTitle } }
    val effectiveSourceFilter = sourceFilter?.takeIf { id -> sourceOptions.any { it.first == id } }
    val scopedEntries = remember(entries, effectiveSourceFilter) {
        entries.filter { effectiveSourceFilter == null || it.sourceId == effectiveSourceFilter }
    }
    val protocolCounts = remember(scopedEntries) {
        scopedEntries.groupingBy { it.profile.protocolDisplayName() }.eachCount()
    }
    val availableProtocolFilters = remember(protocolCounts) {
        listOf("Все") + protocolCounts.keys.sorted()
    }
    val effectiveProtocol = selectedProtocolFilter.takeIf { it in availableProtocolFilters } ?: "Все"
    val listPings = remember(profiles, results, proxyResults) {
        profiles.mapNotNull { profile ->
            listPingMeasurement(results[profile.identity], proxyResults[profile.identity], isUdpAutoProtocol(profile.protocol))
                ?.let { profile.identity to it }
        }.toMap()
    }
    val orderedEntries = remember(entries, effectiveSourceFilter, searchQuery, sortMode, listPings, effectiveProtocol) {
        filterServerBrowserEntries(entries, effectiveSourceFilter, searchQuery, sortMode, listPings).filter {
            effectiveProtocol == "Все" || it.profile.protocolDisplayName() == effectiveProtocol
        }
    }
    val selectedEntryKey = remember(entries, selectedKey, selectedSourceUrl) {
        entries.firstOrNull { it.profile.identity == selectedKey && it.sourceUrl == selectedSourceUrl }?.key
            ?: entries.firstOrNull { it.profile.identity == selectedKey }?.key
    }
    var status by remember { mutableStateOf("Выберите сервер для подключения. Подробные проверки доступны во вкладке «Пинг».") }
    LaunchedEffect(Unit) {
        val initial = withContext(Dispatchers.IO) {
            val loadedProfiles = store.profiles()
            val savedPings = loadedProfiles.mapNotNull { profile ->
                pingPrefs.getString(profile.identity, null)?.let { profile.identity to it }
            }.toMap()
            val savedProxy = loadedProfiles.mapNotNull { profile ->
                pingPrefs.getString("${profile.identity}:outbound_probe_result", null)?.let { profile.identity to it }
            }.toMap()
            val savedHttps = loadedProfiles.mapNotNull { profile ->
                pingPrefs.getString("${profile.identity}:https_result", null)?.let { profile.identity to it }
            }.toMap()
            Triple(loadedProfiles, store.selected()?.identity, savedPings) to Triple(savedProxy, savedHttps, loadEntries(loadedProfiles))
        }
        profiles = initial.first.first
        selectedKey = initial.first.second
        results = initial.first.third
        proxyResults = initial.second.first
        httpsResults = initial.second.second
        entries = initial.second.third
        loading = false
    }
    LaunchedEffect(selectionRevision) {
        if (selectionRevision > 0) {
            selectedKey = withContext(Dispatchers.IO) { store.selected()?.identity }
            selectedSourceUrl = subscriptionPrefs.getString("home_last_selected_subscription", null)
        }
    }
    LaunchedEffect(refreshRequest) {
        if (refreshRequest > 0) {
            loading = true
            val latest = withContext(Dispatchers.IO) {
                val loadedProfiles = store.profiles()
                val savedPings = loadedProfiles.mapNotNull { profile ->
                    pingPrefs.getString(profile.identity, null)?.let { profile.identity to it }
                }.toMap()
                val savedProxy = loadedProfiles.mapNotNull { profile ->
                    pingPrefs.getString("${profile.identity}:outbound_probe_result", null)?.let { profile.identity to it }
                }.toMap()
                val savedHttps = loadedProfiles.mapNotNull { profile ->
                    pingPrefs.getString("${profile.identity}:https_result", null)?.let { profile.identity to it }
                }.toMap()
                Triple(loadedProfiles, store.selected()?.identity, savedPings) to Triple(savedProxy, savedHttps, loadEntries(loadedProfiles))
            }
            profiles = latest.first.first
            selectedKey = latest.first.second
            results = latest.first.third
            proxyResults = latest.second.first
            httpsResults = latest.second.second
            entries = latest.second.third
            status = "Список обновлён: ${latest.first.first.size} серверов"
            loading = false
        }
    }

    Column(modifier.fillMaxSize()) {
      ScreenColumn(Modifier.weight(1f)) {
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            IconButton(onClick = onBack) { Icon(Icons.Default.ArrowBack, "На главный экран") }
            Text("Все серверы", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
        }
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text("${entries.size} серверов", fontWeight = FontWeight.SemiBold)
                Text("Выберите сервер или найдите его в подписке", color = Muted, style = MaterialTheme.typography.bodySmall)
            }
            TextButton(onClick = { refreshRequest++ }, enabled = !loading) {
                Icon(Icons.Default.Refresh, null)
                Spacer(Modifier.width(5.dp))
                Text("Обновить")
            }
        }
        if (sourceOptions.isNotEmpty()) {
            Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                FilterChip(selected = effectiveSourceFilter == null, onClick = {
                    sourceFilter = null
                    selectedProtocolFilter = "Все"
                }, label = { Text("Все · ${entries.size}") })
                sourceOptions.forEach { (id, title) ->
                    FilterChip(selected = effectiveSourceFilter == id, onClick = {
                        sourceFilter = id
                        selectedProtocolFilter = "Все"
                    }, label = { Text(title, maxLines = 1) })
                }
            }
        }
        OutlinedTextField(
            value = searchQuery,
            onValueChange = { searchQuery = it },
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
            label = { Text("Поиск сервера, адреса или протокола") },
            placeholder = { Text("Например, VLESS или example.com") },
            trailingIcon = {
                if (searchQuery.isNotEmpty()) {
                    IconButton(onClick = { searchQuery = "" }) {
                        Icon(Icons.Default.Close, contentDescription = "Очистить поиск")
                    }
                }
            }
        )
        Row(
            Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(7.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            availableProtocolFilters.forEach { protocol ->
                val count = if (protocol == "Все") scopedEntries.size else protocolCounts[protocol] ?: 0
                FilterChip(
                    selected = effectiveProtocol == protocol,
                    onClick = { selectedProtocolFilter = protocol },
                    label = { Text("$protocol · $count", maxLines = 1) },
                    leadingIcon = if (protocol == "Все") null else ({
                        Box(Modifier.size(7.dp).background(
                            when (protocol.lowercase()) {
                                "vless" -> Color(0xFF8F9DFF)
                                "vmess" -> Color(0xFF63B8FF)
                                "trojan" -> Color(0xFFFFB86B)
                                "shadowsocks" -> Color(0xFF71D6C1)
                                "hysteria", "hysteria2" -> Color(0xFFD19AFF)
                                "tuic" -> Color(0xFFFF8FA3)
                                "wireguard", "amneziawg" -> Color(0xFF78D99A)
                                else -> Accent
                            }, CircleShape
                        ))
                    })
                )
            }
        }
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Text("Найдено: ${orderedEntries.size} из ${scopedEntries.size}", color = Muted,
                style = MaterialTheme.typography.bodySmall, modifier = Modifier.weight(1f))
            ServerSortMenu(sortMode) { next ->
                sortMode = next
                browserPrefs.edit().putInt("all_servers_sort", next).apply()
            }
        }
        if (status.startsWith("Не удалось") || status.startsWith("Сохраняю") || status.startsWith("Выбран сервер")) {
            Text(status, color = Muted, style = MaterialTheme.typography.labelSmall)
        }
        if (loading) {
            PanelCard {
                Icon(Icons.Default.HourglassEmpty, contentDescription = "Загрузка", tint = Accent, modifier = Modifier.size(24.dp))
                Text("Загружаю серверы…", color = Muted)
            }
        } else if (profiles.isEmpty()) {
            PanelCard {
                Icon(Icons.Default.Dns, null, tint = Accent, modifier = Modifier.size(30.dp))
                Text("Список серверов пуст", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
                Text("Импортируйте профиль во вкладке «Профили», затем нажмите «Обновить».", color = Muted)
            }
        } else if (orderedEntries.isEmpty()) {
            PanelCard {
                Icon(Icons.Default.SearchOff, null, tint = Accent, modifier = Modifier.size(28.dp))
                Text("Серверы не найдены", fontWeight = FontWeight.SemiBold)
                Text("Измените поисковый запрос или очистите поле поиска.", color = Muted)
            }
        } else {
            
            LazyColumn(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(3.dp),
                contentPadding = PaddingValues(bottom = 12.dp)
            ) {
                items(orderedEntries, key = { it.key }, contentType = { "server" }) { entry ->
                    val profile = entry.profile
                    val key = profile.identity
                    val isSelected = selectedEntryKey == entry.key
                    val pingValue = listPings[key]
                    Card(
                        onClick = {
                            val logical = entry.logicalGroup
                            val source = entry.sourceUrl
                            if (logical != null && logical.group.isAutomatic() && source != null) {
                                onAutoGroupSelected(source, logical.members.map { it.identity }.toSet())
                            } else {
                            status = "Сохраняю выбранный сервер…"
                            Thread({
                                val saved = runCatching {
                                    store.select(profile)
                                    val editor = subscriptionPrefs.edit()
                                    if (entry.sourceUrl != null) {
                                        editor.putString("selected_profile_${entry.sourceId}", key)
                                            .putString("home_last_selected_subscription", entry.sourceUrl)
                                            .putString("home_expanded_subscription", entry.sourceUrl)
                                            .putBoolean("home_all_subscriptions_collapsed", false)
                                    } else {
                                        editor.remove("home_last_selected_subscription")
                                            .remove("home_expanded_subscription")
                                            .putBoolean("home_all_subscriptions_collapsed", true)
                                    }
                                    editor.apply()
                                }
                                Handler(Looper.getMainLooper()).post {
                                    saved.onSuccess {
                                        selectedKey = key
                                        selectedSourceUrl = entry.sourceUrl
                                        status = "Выбран сервер: ${profile.name} (${profile.protocol})"
                                        onSelectServer(profile)
                                    }.onFailure {
                                        status = "Не удалось сохранить сервер: ${it.message}"
                                    }
                                }
                            }, "Vento-server-select").start()
                            }
                        },
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(12.dp),
                        border = androidx.compose.foundation.BorderStroke(
                            if (isSelected) 1.5.dp else 1.dp,
                            if (isSelected) Color.White.copy(alpha = 0.22f) else Color.Transparent
                        ),
                        colors = CardDefaults.cardColors(
                            containerColor = Color(0xFF152238)
                        )
                    ) {                        Row(
                            Modifier.fillMaxWidth().padding(horizontal = 10.dp, vertical = 7.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(
                                Modifier.weight(1f),
                                verticalArrangement = Arrangement.spacedBy(2.dp)
                            ) {
                                Text(
                                    profile.displayServerTitle(),
                                    modifier = Modifier.fillMaxWidth(),
                                    color = Color.White,
                                    style = MaterialTheme.typography.titleSmall,
                                    fontWeight = FontWeight.SemiBold
                                )
                                CompactServerMeta(profile, modifier = Modifier.fillMaxWidth())
                                val providerCaption = if (entry.logicalGroup != null) entry.logicalGroup.group.description else profile.description
                                providerCaption?.takeIf { it.isNotBlank() && it != profile.name }?.let {
                                    Text(it, color = Muted, style = MaterialTheme.typography.labelSmall)
                                }
                                Text(entry.sourceTitle, color = Muted, style = MaterialTheme.typography.labelSmall)
                                Row(
                                    Modifier.fillMaxWidth(),
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    if (isSelected) {
                                        Icon(
                                            Icons.Default.CheckCircle,
                                            contentDescription = null,
                                            tint = Color(0xFF62E0CF),
                                            modifier = Modifier.size(14.dp)
                                        )
                                        Spacer(Modifier.width(4.dp))
                                        Text(
                                            "Выбран",
                                            color = Color(0xFF62E0CF),
                                            style = MaterialTheme.typography.labelSmall,
                                            fontWeight = FontWeight.SemiBold
                                        )
                                    }
                                    Spacer(Modifier.weight(1f))
                                    PingQualityBars(pingValue)
                                    Spacer(Modifier.width(5.dp))
                                    Text(
                                        pingDisplayLabel(pingValue ?: if (isUdpAutoProtocol(profile.protocol)) "UDP · TCP не применяется" else null),
                                        color = if (pingValue == null) Muted else Color.White,
                                        style = MaterialTheme.typography.labelSmall
                                    )
                                }
                                val proxyValue = proxyResults[key]?.takeUnless { isUdpAutoProtocol(profile.protocol) }
                                val httpsValue = httpsResults[key]
                                if (proxyValue != null || httpsValue != null) {
                                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                                        proxyValue?.let {
                                            Text(
                                                pingDisplayLabel(if (it.contains("URLTest OK")) it else "Нет ответа · URLTest"),
                                                modifier = Modifier.weight(1f, fill = false),
                                                color = if (it.contains("URLTest OK")) Color(0xFF62E0CF) else Muted,
                                                style = MaterialTheme.typography.labelSmall,
                                                maxLines = 1
                                            )
                                        }
                                        httpsValue?.let {
                                            Text(
                                                it,
                                                modifier = Modifier.weight(1f, fill = false),
                                                color = if (it.startsWith("HTTPS OK")) Color(0xFF62E0CF) else Color(0xFFFF9A9A),
                                                style = MaterialTheme.typography.labelSmall,
                                                maxLines = 1
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
      }
    }
}

private data class ImportResult(
    val subscriptions: List<String>,
    val count: Int,
    val profiles: List<VpnProfile>,
    val selectedKey: String?,
    val normalizedSource: String
)

@Composable
fun ProfilesHub(modifier: Modifier, onDismiss: () -> Unit, initialAction: String,
    onAutoGroupSelected: (String, Set<String>) -> Unit
) {
    val context = LocalContext.current
    val profileUiScope = rememberCoroutineScope()
    var profileSettingsRevision by remember { mutableStateOf(0) }
    var pendingAlertText by remember { mutableStateOf("") }
    val notificationPermission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        if (granted && pendingAlertText.isNotBlank()) {
            SubscriptionAlertNotifier.post(context, "Vento: подписки требуют внимания", pendingAlertText)
        }
    }
    val store = remember { VpnProfileStore(context) }
    var profiles by remember { mutableStateOf(emptyList<VpnProfile>()) }
    var selectedKey by remember { mutableStateOf<String?>(null) }
    var profilesLoaded by remember { mutableStateOf(false) }
    LaunchedEffect(Unit) {
        val initial = withContext(Dispatchers.IO) { store.profiles() to store.selected()?.identity }
        profiles = initial.first
        selectedKey = initial.second
        profilesLoaded = true
    }
    val subscriptionPrefs = remember { context.getSharedPreferences("vento_subscriptions", Context.MODE_PRIVATE) }
    var subscriptions by remember {
        mutableStateOf(subscriptionPrefs.getStringSet("urls", emptySet()).orEmpty().toList().sorted())
    }
    // Background refresh workers update SharedPreferences without a screen callback.
    // Observe source changes and reload the screen state off the main thread.
    var sourceRefreshRequest by remember { mutableStateOf(0) }
    DisposableEffect(subscriptionPrefs) {
        val handler = Handler(Looper.getMainLooper())
        val pendingReload = Runnable { sourceRefreshRequest++ }
        val listener = android.content.SharedPreferences.OnSharedPreferenceChangeListener { _, key ->
            if (key == "urls" || key == null || key.startsWith("profiles_") ||
                key.startsWith("profile_names_") || key.startsWith("provider_order_") || key.startsWith("provider_sort_") || key.startsWith("groups_") || key.startsWith("client_counts_")
            ) {
                handler.removeCallbacks(pendingReload)
                handler.postDelayed(pendingReload, 120L)
            }
        }
        subscriptionPrefs.registerOnSharedPreferenceChangeListener(listener)
        onDispose {
            handler.removeCallbacks(pendingReload)
            subscriptionPrefs.unregisterOnSharedPreferenceChangeListener(listener)
        }
    }
    LaunchedEffect(sourceRefreshRequest) {
        if (sourceRefreshRequest > 0) {
            val refreshed = withContext(Dispatchers.IO) {
                store.profiles() to subscriptionPrefs.getStringSet("urls", emptySet()).orEmpty().toList().sorted()
            }
            profiles = refreshed.first
            subscriptions = refreshed.second
        }
    }
    var expandedSubscription by remember { mutableStateOf<String?>(null) }
    var flatProfileUrls by remember { mutableStateOf<Set<String>>(emptySet()) }
    var intervalMenuFor by remember { mutableStateOf<String?>(null) }
    var pendingDeleteSubscription by remember { mutableStateOf<String?>(null) }
    fun subscriptionProfileIds(url: String): Set<String> =
        subscriptionPrefs.getStringSet("profiles_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)}", emptySet()).orEmpty()
    val pingPrefs = remember { context.getSharedPreferences("vento_server_ping", Context.MODE_PRIVATE) }
    var pingResults by remember { mutableStateOf<Map<String, String>>(emptyMap()) }
    var subscriptionPingRunning by remember { mutableStateOf(false) }
    var subscriptionPingProgress by remember { mutableStateOf(0) }
    var subscriptionPingTotal by remember { mutableStateOf(0) }
    var subscriptionPingStatus by remember { mutableStateOf("") }
    // Read ping history off the UI thread; a large subscription can contain hundreds of entries.
    LaunchedEffect(profiles) {
        pingResults = withContext(Dispatchers.IO) {
            profiles.mapNotNull { profile ->
                readListPing(pingPrefs, profile)?.let { profile.identity to it.first }
            }.toMap()
        }
    }
    // Cache subscription-to-profile grouping; avoid rescanning hundreds of profiles on every recomposition.
    val currentProfileIdentities = remember(profiles) { profiles.mapTo(mutableSetOf()) { it.identity } }
    val subscriptionProfiles = remember(profiles, subscriptions, sourceRefreshRequest) {
        subscriptions.associateWith { url ->
            val key = com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)
            val ids = subscriptionProfileIds(url)
            profilesForSubscription(
                profiles, ids, subscriptionPrefs.getString("profile_names_$key", null),
                subscriptionPrefs.getString("provider_order_$key", null), currentProfileIdentities
            )
        }
    }
    val linkedProfileIds = remember(subscriptionProfiles) {
        subscriptionProfiles.values.flatten().mapTo(mutableSetOf()) { it.identity }
    }
    val subscriptionServerCount = remember(subscriptionProfiles) {
        subscriptionProfiles.values.sumOf { it.size }
    }
    val subscriptionWarnings = subscriptions.mapNotNull { url ->
        val key = com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)
        val expires = if (subscriptionPrefs.contains("expire_$key")) subscriptionPrefs.getLong("expire_$key", 0L) else 0L
        val total = if (subscriptionPrefs.contains("total_$key")) subscriptionPrefs.getLong("total_$key", 0L) else 0L
        val used = (subscriptionPrefs.getLong("upload_$key", 0L) + subscriptionPrefs.getLong("download_$key", 0L))
        val daysLeft = if (expires > 0L) (expires * 1000L - System.currentTimeMillis()) / 86_400_000L else Long.MAX_VALUE
        val lowTraffic = total > 0L && used < total && (total - used).toDouble() / total.toDouble() <= 0.10
        when {
            expires > 0L && daysLeft < 0L -> "${url.substringAfter("://").take(30)}: подписка истекла"
            expires > 0L && daysLeft <= 7L -> "${url.substringAfter("://").take(30)}: осталось ${daysLeft.coerceAtLeast(0)} дн."
            lowTraffic -> "${url.substringAfter("://").take(30)}: осталось менее 10% трафика"
            else -> null
        }
    }
    val subscriptionAlertText = subscriptionWarnings.joinToString("\n")
    val standaloneProfiles = remember(profiles, linkedProfileIds) {
        profiles.filterNot { it.identity in linkedProfileIds }
    }
    var input by remember { mutableStateOf("") }
    var loading by remember { mutableStateOf(false) }
    var bulkRefreshProgress by remember { mutableStateOf(0) }
    var bulkRefreshTotal by remember { mutableStateOf(0) }
    var bulkRefreshSummary by remember { mutableStateOf("") }
    var message by remember { mutableStateOf("Добавьте свою HTTPS-ссылку подписки или отдельную ссылку профиля") }
    var addMenuExpanded by remember { mutableStateOf(false) }
    val clipboard = LocalClipboardManager.current
    val importScope = rememberCoroutineScope()
    val profileQrScanLauncher = rememberLauncherForActivityResult(ScanContract()) { result ->
        val value = result.contents?.trim().orEmpty()
        if (value.isNotEmpty()) {
            input = value
            message = "QR-код считан. Проверьте содержимое и нажмите «Импортировать»."
        } else if (result.contents == null) {
            Toast.makeText(context, "Сканирование QR отменено", Toast.LENGTH_SHORT).show()
        } else {
            Toast.makeText(context, "В QR-коде нет текста или ссылки", Toast.LENGTH_LONG).show()
        }
    }
    fun startProfileQrScan() {
        profileQrScanLauncher.launch(
            ScanOptions()
                .setDesiredBarcodeFormats(ScanOptions.QR_CODE)
                .setPrompt("Наведите камеру на QR-код")
                .setBeepEnabled(false)
                .setOrientationLocked(false)
        )
    }
    val fileImportLauncher = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            importScope.launch {
                val result = withContext(Dispatchers.IO) {
                    runCatching { readProfileImportFile(context, uri) }
                }
                result.onSuccess { content ->
                    if (content.isNotBlank()) {
                        input = content
                        message = "Файл загружен. Нажмите «Импортировать», чтобы добавить профили."
                    } else {
                        Toast.makeText(context, "Файл пуст", Toast.LENGTH_LONG).show()
                    }
                }.onFailure { error ->
                    Toast.makeText(context, error.message ?: "Не удалось прочитать файл", Toast.LENGTH_LONG).show()
                }
            }
        }
    }
    var initialActionHandled by remember { mutableStateOf(false) }
    LaunchedEffect(initialAction, profilesLoaded) {
        // JSON export needs the complete profile snapshot; don't race the IO load.
        if (initialActionHandled) return@LaunchedEffect
        if (initialAction == "export" && !profilesLoaded) return@LaunchedEffect
        initialActionHandled = true
        when (initialAction) {
            "clipboard", "json" -> {
                input = clipboard.getText()?.text.orEmpty()
                if (input.isBlank()) Toast.makeText(context, "Буфер обмена пуст", Toast.LENGTH_SHORT).show()
            }
            "manual" -> input = ""
            "subscription" -> Toast.makeText(context, "Вставьте HTTPS-ссылку подписки в поле ниже", Toast.LENGTH_SHORT).show()
            "qr" -> startProfileQrScan()
            "file" -> fileImportLauncher.launch(arrayOf("text/*", "application/json", "application/octet-stream"))
            "export" -> {
                runCatching {
                    val outbounds = JSONArray()
                    profiles.forEach { profile ->
                        val config = JSONObject(ProtocolSingBoxConfig.create(profile))
                        val items = config.optJSONArray("outbounds") ?: JSONArray()
                        for (index in 0 until items.length()) {
                            val outbound = items.optJSONObject(index) ?: continue
                            if (outbound.optString("tag") == "proxy") outbounds.put(outbound)
                        }
                    }
                    require(outbounds.length() > 0) { "Нет профилей для экспорта" }
                    outbounds.put(JSONObject().put("type", "direct").put("tag", "direct"))
                    JSONObject().put("outbounds", outbounds).toString(2)
                }.onSuccess { clipboard.setText(AnnotatedString(it)); Toast.makeText(context, "JSON скопирован", Toast.LENGTH_SHORT).show() }
                 .onFailure { Toast.makeText(context, it.message ?: "Не удалось сформировать JSON", Toast.LENGTH_LONG).show() }
            }
            else -> if (initialAction.startsWith("subscription|")) {
                input = initialAction.substringAfter("subscription|")
            }
        }
    }

    // Profiles is a dedicated full-content screen, not a floating dialog over Home.
    Surface(
        modifier = modifier.fillMaxSize(),
        shape = RoundedCornerShape(0.dp),
        color = Color(0xFF0D1627)
    ) {
    Column(Modifier.fillMaxSize()) {
    ScreenColumn(Modifier.weight(1f).verticalScroll(rememberScrollState())) {
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            IconButton(onClick = onDismiss) {
                Icon(Icons.Default.ArrowBack, contentDescription = "Назад", tint = Color(0xFFE7E4F5))
            }
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text("Профили", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
                Text("Подписки, серверы и импорт", style = MaterialTheme.typography.bodyMedium, color = Muted)
            }
            Box {
                FilledIconButton(onClick = { addMenuExpanded = true }) {
                    Icon(Icons.Default.Add, contentDescription = "Добавить")
                }
                DropdownMenu(expanded = addMenuExpanded, onDismissRequest = { addMenuExpanded = false }) {
                    DropdownMenuItem(text = { Text("Добавить подписку") }, leadingIcon = { Icon(Icons.Default.CloudDownload, null) }, onClick = {
                        addMenuExpanded = false
                        Toast.makeText(context, "Вставьте HTTPS-ссылку подписки в поле ниже", Toast.LENGTH_SHORT).show()
                    })
                    DropdownMenuItem(text = { Text("Вставить из буфера обмена") }, leadingIcon = { Icon(Icons.Default.ContentPaste, null) }, onClick = {
                        addMenuExpanded = false
                        input = clipboard.getText()?.text.orEmpty()
                        if (input.isBlank()) Toast.makeText(context, "Буфер обмена пуст", Toast.LENGTH_SHORT).show()
                    })
                    DropdownMenuItem(text = { Text("QR-код") }, leadingIcon = { Icon(Icons.Default.QrCodeScanner, null) }, onClick = {
                        addMenuExpanded = false
                        startProfileQrScan()
                    })
                    DropdownMenuItem(text = { Text("Ручной ввод") }, leadingIcon = { Icon(Icons.Default.Edit, null) }, onClick = {
                        addMenuExpanded = false
                        input = ""
                        Toast.makeText(context, "Введите ссылку или конфигурацию в поле ниже", Toast.LENGTH_SHORT).show()
                    })
                    DropdownMenuItem(text = { Text("Вставить JSON") }, leadingIcon = { Icon(Icons.Default.DataObject, null) }, onClick = {
                        addMenuExpanded = false
                        input = clipboard.getText()?.text.orEmpty()
                        if (input.isBlank()) Toast.makeText(context, "В буфере обмена нет JSON", Toast.LENGTH_SHORT).show()
                    })
                    DropdownMenuItem(text = { Text("Копировать JSON") }, leadingIcon = { Icon(Icons.Default.ContentCopy, null) }, onClick = {
                        addMenuExpanded = false
                        val exported = runCatching {
                            val outbounds = JSONArray()
                            profiles.forEach { profile ->
                                val config = JSONObject(ProtocolSingBoxConfig.create(profile))
                                val items = config.optJSONArray("outbounds") ?: JSONArray()
                                for (index in 0 until items.length()) {
                                    val outbound = items.optJSONObject(index) ?: continue
                                    if (outbound.optString("tag") == "proxy") outbounds.put(outbound)
                                }
                            }
                            require(outbounds.length() > 0) { "Нет профилей для экспорта" }
                            outbounds.put(JSONObject().put("type", "direct").put("tag", "direct"))
                            JSONObject().put("outbounds", outbounds).toString(2)
                        }
                        exported.onSuccess {
                            clipboard.setText(AnnotatedString(it))
                            Toast.makeText(context, "JSON скопирован: ${profiles.size} профилей", Toast.LENGTH_LONG).show()
                        }.onFailure {
                            Toast.makeText(context, it.message ?: "Не удалось сформировать JSON", Toast.LENGTH_LONG).show()
                        }
                    })
                }
            }
        }
        if (subscriptionWarnings.isNotEmpty()) {
            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(containerColor = Color(0xFF3A2A22)),
                shape = RoundedCornerShape(16.dp)
            ) {
                Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(7.dp)) {
                    Text("Внимание: подписки", color = Color(0xFFFFD29A), fontWeight = FontWeight.Bold)
                    subscriptionWarnings.forEach { warning ->
                        Text("• $warning", color = Color.White, style = MaterialTheme.typography.bodySmall)
                    }
                    OutlinedButton(
                        onClick = {
                            pendingAlertText = subscriptionAlertText
                            if (Build.VERSION.SDK_INT >= 33 && !SubscriptionAlertNotifier.canPost(context)) {
                                notificationPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
                            } else {
                                SubscriptionAlertNotifier.post(context, "Vento: подписки требуют внимания", subscriptionAlertText)
                            }
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(Icons.Default.NotificationsActive, null, modifier = Modifier.size(17.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Отправить системное уведомление")
                    }
                }
            }
        }
        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(18.dp),
            colors = CardDefaults.cardColors(containerColor = Color(0xFF171F3D))
        ) {
            Row(Modifier.fillMaxWidth().padding(14.dp), verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Default.CloudDownload, null, tint = Accent, modifier = Modifier.size(26.dp))
                Spacer(Modifier.width(10.dp))
                Column(Modifier.weight(1f)) {
                    Text("Импорт подписки", fontWeight = FontWeight.Bold)
                    Text("Вставьте HTTPS-ссылку или отдельный профиль", color = Muted, style = MaterialTheme.typography.bodySmall)
                }
                if (loading) Icon(Icons.Default.HourglassEmpty, contentDescription = "Загрузка", tint = Accent, modifier = Modifier.size(22.dp))
                else Icon(Icons.Default.AddLink, null, tint = Accent)
            }
        }
        val pingedServerCount = pingResults.size
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            StatTile("Серверов подписок", subscriptionServerCount.toString(), Modifier.weight(1f))
            StatTile("Профилей", profiles.size.toString(), Modifier.weight(1f))
            StatTile("С пингом", pingedServerCount.toString(), Modifier.weight(1f))
        }
        PanelCard {
            OutlinedTextField(
                value = input,
                onValueChange = { input = it },
                modifier = Modifier.fillMaxWidth(),
                label = { Text("Ссылка профиля или URL подписки") },
                placeholder = { Text("vless://… · vmess://… · trojan://… · ss://… · hy2://… · tuic://… · https://…") },
                singleLine = true
            )
            Button(
                onClick = {
                    val source = input.trim()
                    if (source.isNotEmpty() && !loading) {
                        loading = true
                        message = "Загружаю источник и добавляю найденные профили…"
                        val importStartedAt = SystemClock.elapsedRealtime()
                        val importDiagnostics = DiagnosticsStore(context)
                        importDiagnostics.add("PROFILE_IMPORT start build=${BuildConfig.CI_RUN_NUMBER}")
                        Thread({
                            val result = runCatching {
                                val normalizedSource = VpnSubscriptionParser.normalizeImportSource(source)
                                val importGeneration = if (normalizedSource.startsWith("https://", true)) com.vento.vpn.platform.SubscriptionMutationLock.generation(subscriptionPrefs, normalizedSource) else null
                                val fetchStartedAt = SystemClock.elapsedRealtime()
                                val download = if (normalizedSource.startsWith("https://", true)) SubscriptionRequestIdentity.load(context, normalizedSource) else null
                                val fetched = download?.fetched
                                if (download != null) importDiagnostics.add("PROFILE_IMPORT formats=${download.counts}")
                                val payload = fetched?.payload ?: normalizedSource
                                if (fetched != null) importDiagnostics.add("PROFILE_IMPORT fetch_parse_ms=${SystemClock.elapsedRealtime() - fetchStartedAt} status=${fetched.httpStatusCode} content_type_present=${fetched.contentType != null} bytes=${fetched.responseBytes} format=${fetched.responseFormat} uri_count=${fetched.detectedUriCount}")
                                val parsedSubscription = download?.parsed ?: SubscriptionImportPipeline.parseDetailed(payload, normalizedSource, SubscriptionRequestIdentity.headers(context))
                                val entries = parsedSubscription.entries
                                importDiagnostics.add("PROFILE_IMPORT load_parse_ms=${SystemClock.elapsedRealtime() - fetchStartedAt} new_profiles=${entries.size}")
                                val saveStartedAt = SystemClock.elapsedRealtime()
                                synchronized(com.vento.vpn.platform.SubscriptionMutationLock.lock) {
                                    check(importGeneration == null || importGeneration == com.vento.vpn.platform.SubscriptionMutationLock.generation(subscriptionPrefs, normalizedSource)) { "Подписка удалена во время импорта" }
                                    val liveUrls = subscriptionPrefs.getStringSet("urls", emptySet()).orEmpty().sorted()
                                    val savedProfiles = store.saveAllAndGetProfiles(entries)
                                    importDiagnostics.add("PROFILE_IMPORT store_ms=${SystemClock.elapsedRealtime() - saveStartedAt} total_profiles=${savedProfiles.size}")
                                    val isRemoteSubscription = normalizedSource.startsWith("https://", true)
                                    val localProfileSource = "vento-file://${normalizedSource.hashCode()}"
                                    val isGroupedLocalConfig = !isRemoteSubscription && parsedSubscription.groups.any { it.type != "xray-config:single" }
                                    val next = when {
                                        isRemoteSubscription -> (liveUrls + normalizedSource).distinct().sorted()
                                        isGroupedLocalConfig -> (liveUrls + localProfileSource).distinct().sorted()
                                        else -> liveUrls
                                    }
                                    if (isRemoteSubscription || isGroupedLocalConfig) {
                                        val storedSource = if (isRemoteSubscription) normalizedSource else localProfileSource
                                        val storedKey = com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, storedSource)
                                        val previousIds = subscriptionPrefs.getStringSet("profiles_$storedKey", emptySet()).orEmpty()
                                        val ids = entries.mapTo(mutableSetOf()) { it.second.identity }
                                        val otherIds = subscriptionPrefs.getStringSet("urls", emptySet()).orEmpty()
                                            .asSequence().filterNot { it == storedSource }
                                            .flatMap { otherUrl -> subscriptionPrefs.getStringSet("profiles_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, otherUrl)}", emptySet()).orEmpty().asSequence() }
                                            .toSet()
                                        val obsoleteIds = previousIds - ids - otherIds
                                        val editor = subscriptionPrefs.edit()
                                            .putStringSet("profiles_$storedKey", ids)
                                            .putString("provider_order_$storedKey", com.vento.vpn.core.profile.encodeProviderOrder(entries, parsedSubscription.providerOrder))
                            .putInt("provider_sort_$storedKey", fetched?.providerSortMode ?: providerSortMode(parsedSubscription.metadata["subscriptions-sort-type"]) ?: 0)
                                            .putString("profile_names_$storedKey", encodeSubscriptionProfileNames(entries))
                                            .putString("client_counts_$storedKey", download?.counts)
                                            .putString("client_winner_$storedKey", download?.winner)
                                            .putString("groups_$storedKey", SingBoxConfigImporter.encodeGroups(parsedSubscription.groups))
                            .putInt("presentation_schema_$storedKey", SUBSCRIPTION_PRESENTATION_SCHEMA)
                                            .putString("runtime_policy_$storedKey", parsedSubscription.runtimePolicy ?: "")
                                            .putStringSet("urls", next.toSet())
                                            .putLong("updated_$storedKey", fetched?.fetchedAtEpochMillis ?: System.currentTimeMillis())
                                        if (isGroupedLocalConfig) {
                                            editor.putString("title_$storedKey", parsedSubscription.groups.first().name)
                                            editor.putBoolean("local_group_$storedKey", true)
                                            editor.putBoolean("auto_refresh_$storedKey", false)
                                        }
                                        fetched?.uploadBytes?.let { editor.putLong("upload_$storedKey", it) } ?: editor.remove("upload_$storedKey")
                                        fetched?.downloadBytes?.let { editor.putLong("download_$storedKey", it) } ?: editor.remove("download_$storedKey")
                                        fetched?.totalBytes?.let { editor.putLong("total_$storedKey", it) } ?: editor.remove("total_$storedKey")
                                        fetched?.expiresAtEpochSeconds?.let { editor.putLong("expire_$storedKey", it) } ?: editor.remove("expire_$storedKey")
                                        if (fetched?.title != null) editor.putString("title_$storedKey", fetched.title) else if (!isGroupedLocalConfig) editor.remove("title_$storedKey")
                                        fetched?.description?.let { editor.putString("description_$storedKey", it) } ?: editor.remove("description_$storedKey")
                                        fetched?.supportUrl?.let { editor.putString("support_$storedKey", it) } ?: editor.remove("support_$storedKey")
                                        fetched?.webPageUrl?.let { editor.putString("webpage_$storedKey", it) } ?: editor.remove("webpage_$storedKey")
                                        fetched?.renewUrl?.let { editor.putString("renew_$storedKey", it) } ?: editor.remove("renew_$storedKey")
                                        val subscriptionKey = storedKey
                                        if (isRemoteSubscription) editor.putBoolean("auto_refresh_$subscriptionKey", true)
                                        val providerInterval = fetched?.updateIntervalHours
                                        if (providerInterval != null) {
                                            editor.putLong("provider_interval_hours_${subscriptionKey}", providerInterval)
                                            if (!subscriptionPrefs.contains("custom_interval_hours_${subscriptionKey}")) {
                                                editor.putLong("interval_hours_${subscriptionKey}", providerInterval)
                                            }
                                        } else if (!subscriptionPrefs.contains("interval_hours_${subscriptionKey}")) {
                                            editor.putLong("interval_hours_${subscriptionKey}", 6L)
                                        }
                                        val metadataSaveStartedAt = SystemClock.elapsedRealtime()
                                        check(editor.commit()) { "Не удалось сохранить подписку" }
                                        importDiagnostics.add("PROFILE_IMPORT metadata_ms=${SystemClock.elapsedRealtime() - metadataSaveStartedAt}")
                                        if (obsoleteIds.isNotEmpty()) {
                                            store.removeAll(profilesToRemoveAfterSubscriptionRefresh(savedProfiles, obsoleteIds, ids, otherIds))
                                        }
                                        if (isRemoteSubscription) com.vento.vpn.platform.SubscriptionAutoRefresh.schedule(context, normalizedSource, fetched?.updateIntervalHours)
                                    }
                                    val currentProfiles = if (isRemoteSubscription || isGroupedLocalConfig) store.profiles() else savedProfiles
                                    ImportResult(next, entries.size, currentProfiles, store.selected()?.identity, normalizedSource)
                                }
                            }
                            Handler(Looper.getMainLooper()).post {
                                importDiagnostics.add("PROFILE_IMPORT worker_total_ms=${SystemClock.elapsedRealtime() - importStartedAt}")
                                loading = false
                                result.onSuccess { imported ->
                                    importDiagnostics.add("PROFILE_IMPORT ui_applied profiles=${imported.profiles.size}")
                                    subscriptions = imported.subscriptions
                                    profiles = imported.profiles
                                    selectedKey = imported.selectedKey
                                    input = ""
                                    message = "Добавлено профилей: ${imported.count}. Всего сохранено: ${profiles.size}"
                                    if (imported.normalizedSource.startsWith("https://", true)) {
                                        expandedSubscription = imported.normalizedSource
                                        subscriptionPrefs.edit().putBoolean("initial_ping_pending_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, imported.normalizedSource)}", true).apply()
                                        onDismiss()
                                    } else if (subscriptionPrefs.getBoolean("local_group_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, "vento-file://${imported.normalizedSource.hashCode()}")}", false)) {
                                        onDismiss()
                                    }
                                }.onFailure { error ->
                                    val deviceLimit = error.message?.let { it.contains("лимит устройств", true) || (it.contains("максимальн", true) && it.contains("устройств", true)) } == true
                                    importDiagnostics.add("PROFILE_IMPORT failed type=${error.javaClass.simpleName} reason=${if (deviceLimit) "device_limit" else "other"} total_ms=${SystemClock.elapsedRealtime() - importStartedAt}")
                                    message = error.message ?: "Не удалось импортировать профили"
                                }
                            }
                        }, "Vento-profile-import").start()
                    }
                },
                enabled = input.isNotBlank() && !loading,
                modifier = Modifier.fillMaxWidth()
            ) { Text(if (loading) "Импортируем подписку…" else "Добавить ссылку / профиль") }
            if (loading) {
                Text("Получаем список серверов, разбираем ссылки и сохраняем профили. Можно не закрывать экран.", color = Muted, style = MaterialTheme.typography.bodySmall)
            }
            if (subscriptions.isNotEmpty()) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("МОИ ПОДПИСКИ", color = Muted, fontWeight = FontWeight.Bold, style = MaterialTheme.typography.labelLarge, modifier = Modifier.weight(1f))
                    Text("${subscriptions.size} источника", color = Accent, style = MaterialTheme.typography.labelSmall)
                }
                OutlinedButton(
                    onClick = {
                        if (!subscriptionPingRunning && subscriptionServerCount > 0) {
                            subscriptionPingRunning = true
                            subscriptionPingProgress = 0
                            subscriptionPingTotal = subscriptionServerCount
                            subscriptionPingStatus = "Подготовка TCP-проверки…"
                            val candidates = subscriptionProfiles.values.flatten().distinctBy { it.identity }
                            subscriptionPingTotal = candidates.size
                            Thread({
                                val network = AndroidDefaultNetworkMonitor.findPhysicalNetwork(context)
                                if (network == null) {
                                    Handler(Looper.getMainLooper()).post {
                                        subscriptionPingRunning = false
                                        subscriptionPingStatus = "Нет доступной Wi-Fi или мобильной сети"
                                    }
                                } else {
                                    val executor = Executors.newFixedThreadPool(minOf(16, candidates.size.coerceAtLeast(1)))
                                    try {
                                        val completion = java.util.concurrent.ExecutorCompletionService<Pair<String, String>>(executor)
                                        candidates.forEach { profile ->
                                            completion.submit(Callable {
                                                val result = if (isUdpAutoProtocol(profile.protocol)) "UDP · TCP не применяется" else runCatching {
                                                    // DNS is resolved before timing; the displayed value is TCP connect latency.
                                                    val address = network.getAllByName(profile.server).firstOrNull() ?: error("DNS")
                                                    val start = System.nanoTime()
                                                    network.socketFactory.createSocket().use { socket ->
                                                        socket.tcpNoDelay = true
                                                        socket.connect(InetSocketAddress(address, profile.port), 700)
                                                    }
                                                    "${((System.nanoTime() - start) / 1_000_000L).coerceAtLeast(1)} мс · TCP"
                                                }.getOrElse { "— · TCP" }
                                                profile.identity to result
                                            })
                                        }
                                        // A single 20-second deadline bounds the complete scan. Publish
                                        // each completed result immediately so progress is genuinely live.
                                        val deadline = System.nanoTime() + java.util.concurrent.TimeUnit.SECONDS.toNanos(20)
                                        val results = mutableMapOf<String, String>()
                                        val pending = linkedMapOf<String, String>()
                                        var lastPublished = SystemClock.elapsedRealtime()
                                        fun flush() {
                                            if (pending.isEmpty()) return
                                            val batch = pending.toMap()
                                            pending.clear()
                                            val checkedAt = System.currentTimeMillis()
                                            val editor = pingPrefs.edit()
                                            batch.forEach { (identity, result) ->
                                                editor.putString(identity, result).putLong("${identity}:checked_at", checkedAt)
                                            }
                                            editor.apply()
                                            val done = results.size
                                            Handler(Looper.getMainLooper()).post {
                                                pingResults = pingResults + batch
                                                subscriptionPingProgress = done
                                                subscriptionPingStatus = "Проверено: $done из ${candidates.size}"
                                            }
                                            lastPublished = SystemClock.elapsedRealtime()
                                        }
                                        while (results.size < candidates.size) {
                                            val remaining = deadline - System.nanoTime()
                                            if (remaining <= 0L) break
                                            val future = completion.poll(minOf(remaining, 120_000_000L), java.util.concurrent.TimeUnit.NANOSECONDS)
                                            val item = future?.let { runCatching { it.get() }.getOrNull() }
                                            if (item != null) {
                                                results[item.first] = item.second
                                                pending[item.first] = item.second
                                            }
                                            if (pending.size >= 8 || SystemClock.elapsedRealtime() - lastPublished >= 120L) flush()
                                        }
                                        flush()
                                        val checkedCount = results.size
                                        val timedOutCount = candidates.size - checkedCount
                                        Handler(Looper.getMainLooper()).post {
                                            subscriptionPingProgress = checkedCount
                                            subscriptionPingStatus = if (timedOutCount > 0) {
                                                "Проверено: $checkedCount из ${candidates.size}; тайм-аут: $timedOutCount"
                                            } else {
                                                "Проверено: $checkedCount из ${candidates.size}"
                                            }
                                        }
                                    } finally {
                                        executor.shutdownNow()
                                    }
                                    Handler(Looper.getMainLooper()).post {
                                        subscriptionPingRunning = false
                                        subscriptionPingStatus = if (subscriptionPingProgress < candidates.size) "Проверка завершена: ${subscriptionPingProgress} из ${candidates.size}" else "Проверка завершена: ${candidates.size} серверов"
                                    }
                                }
                            }, "Vento-subscriptions-tcp-scan").start()
                        }
                    },
                    enabled = !subscriptionPingRunning && subscriptionServerCount > 0,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.Default.Speed, null, modifier = Modifier.size(17.dp))
                    Spacer(Modifier.width(6.dp))
                    Text(if (subscriptionPingRunning) "Проверка TCP…" else "Проверить пинг серверов")
                }
                if (subscriptionPingRunning) {
                    LinearProgressIndicator(
                        progress = { if (subscriptionPingTotal == 0) 0f else subscriptionPingProgress.toFloat() / subscriptionPingTotal },
                        modifier = Modifier.fillMaxWidth()
                    )
                }
                if (subscriptionPingStatus.isNotBlank()) {
                    Text(subscriptionPingStatus, color = if (subscriptionPingRunning) Accent else Muted, style = MaterialTheme.typography.labelSmall)
                }
                OutlinedButton(
                    onClick = {
                        if (!loading && subscriptions.any { it.startsWith("https://", true) }) {
                            val sources = subscriptions.filter { it.startsWith("https://", true) }
                            loading = true
                            bulkRefreshProgress = 0
                            bulkRefreshTotal = sources.size
                            bulkRefreshSummary = ""
                            message = "Начинаю последовательное обновление всех подписок…"
                            Thread({
                                val outcomes = mutableListOf<String>()
                                var latestProfiles = store.profiles()
                                for ((index, sourceUrl) in sources.withIndex()) {
                                    val outcome = runCatching {
                                        val generation = com.vento.vpn.platform.SubscriptionMutationLock.generation(subscriptionPrefs, sourceUrl)
                                        val download = SubscriptionRequestIdentity.load(context, sourceUrl)
                                        val fetched = download.fetched
                                        val parsedSubscription = download.parsed
                                                         val outcomeText = com.vento.vpn.platform.SubscriptionMutationLock.withCurrent(subscriptionPrefs, sourceUrl, generation) {
                                        val entries = parsedSubscription.entries
                                        require(entries.isNotEmpty()) { "Подписка не содержит профилей" }
                                        val key = com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, sourceUrl)
                                        val previousIds = subscriptionPrefs.getStringSet("profiles_$key", emptySet()).orEmpty()
                                        val newIds = entries.mapTo(mutableSetOf()) { it.second.identity }
                                        val otherIds = subscriptionPrefs.getStringSet("urls", emptySet()).orEmpty()
                                            .asSequence().filter { it != sourceUrl }
                                            .flatMap { otherUrl -> subscriptionPrefs.getStringSet("profiles_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, otherUrl)}", emptySet()).orEmpty().asSequence() }
                                            .toSet()
                                        val obsoleteIds = previousIds - newIds - otherIds
                                        latestProfiles = store.saveAllAndGetProfiles(entries)
                                        val editor = subscriptionPrefs.edit()
                                            .putStringSet("profiles_$key", newIds)
                                                        .putString("provider_order_$key", com.vento.vpn.core.profile.encodeProviderOrder(entries, parsedSubscription.providerOrder))
                            .putInt("provider_sort_$key", fetched?.providerSortMode ?: providerSortMode(parsedSubscription.metadata["subscriptions-sort-type"]) ?: 0)
                                                        .putString("profile_names_$key", encodeSubscriptionProfileNames(entries))
                                                        .putString("client_counts_$key", download.counts)
                                                        .putString("client_winner_$key", download.winner)
                                             .putString("groups_$key", SingBoxConfigImporter.encodeGroups(parsedSubscription.groups))
                            .putInt("presentation_schema_$key", SUBSCRIPTION_PRESENTATION_SCHEMA)
                                             .putString("runtime_policy_$key", parsedSubscription.runtimePolicy ?: "")
                                            .putLong("updated_$key", fetched.fetchedAtEpochMillis)
                                        fetched.uploadBytes?.let { editor.putLong("upload_$key", it) } ?: editor.remove("upload_$key")
                                        fetched.downloadBytes?.let { editor.putLong("download_$key", it) } ?: editor.remove("download_$key")
                                        fetched.totalBytes?.let { editor.putLong("total_$key", it) } ?: editor.remove("total_$key")
                                        fetched.expiresAtEpochSeconds?.let { editor.putLong("expire_$key", it) } ?: editor.remove("expire_$key")
                                        fetched.title?.let { editor.putString("title_$key", it) } ?: editor.remove("title_$key")
                                        fetched.description?.let { editor.putString("description_$key", it) } ?: editor.remove("description_$key")
                                        fetched.supportUrl?.let { editor.putString("support_$key", it) } ?: editor.remove("support_$key")
                                        fetched.webPageUrl?.let { editor.putString("webpage_$key", it) } ?: editor.remove("webpage_$key")
                                        fetched.renewUrl?.let { editor.putString("renew_$key", it) } ?: editor.remove("renew_$key")
                                        fetched.subExpireEnabled?.let { editor.putBoolean("sub_expire_$key", it) } ?: editor.remove("sub_expire_$key")
                                        fetched.subExpireButtonLink?.let { editor.putString("sub_expire_link_$key", it) } ?: editor.remove("sub_expire_link_$key")
                                        fetched.subInfoText?.let { editor.putString("sub_info_text_$key", it) } ?: editor.remove("sub_info_text_$key")
                                        fetched.subInfoColor?.let { editor.putString("sub_info_color_$key", it) } ?: editor.remove("sub_info_color_$key")
                                        fetched.subInfoButtonText?.let { editor.putString("sub_info_button_text_$key", it) } ?: editor.remove("sub_info_button_text_$key")
                                        fetched.subInfoButtonLink?.let { editor.putString("sub_info_button_link_$key", it) } ?: editor.remove("sub_info_button_link_$key")
                                        fetched.deviceLimitMessage?.let { editor.putString("device_limit_message_$key", it) } ?: editor.remove("device_limit_message_$key")
                                        fetched.updateIntervalHours?.let { providerInterval ->
                                            editor.putLong("provider_interval_hours_$key", providerInterval)
                                            if (!subscriptionPrefs.contains("custom_interval_hours_$key")) {
                                                editor.putLong("interval_hours_$key", providerInterval)
                                            }
                                        }
                                        check(editor.commit()) { "Не удалось сохранить метаданные подписки" }
                                        if (obsoleteIds.isNotEmpty()) {
                                            store.removeAll(profilesToRemoveAfterSubscriptionRefresh(latestProfiles, obsoleteIds, newIds, otherIds))
                                            latestProfiles = store.profiles()
                                        }
                                        com.vento.vpn.platform.SubscriptionAutoRefresh.schedule(context, sourceUrl, fetched.updateIntervalHours)
                                        "${sourceUrl.substringAfter("://").take(32)}: обновлено, ${entries.size} серверов"
                                        }
                                        outcomeText
                                    }.getOrElse { error ->
                                        "${sourceUrl.substringAfter("://").take(32)}: ошибка — ${error.message ?: "неизвестная ошибка"}"
                                    }
                                    outcomes += outcome
                                    Handler(Looper.getMainLooper()).post {
                                        bulkRefreshProgress = index + 1
                                        bulkRefreshSummary = outcomes.joinToString("\n")
                                    }
                                }
                                val selected = store.selected()?.identity
                                Handler(Looper.getMainLooper()).post {
                                    loading = false
                                    profiles = latestProfiles
                                    selectedKey = selected
                                    bulkRefreshSummary = outcomes.joinToString("\n")
                                    val ok = outcomes.count { it.contains(": обновлено,") }
                                    message = "Обновление завершено: $ok из ${sources.size} подписок успешно."
                                }
                            }, "Vento-bulk-subscription-refresh").start()
                        }
                    },
                    enabled = !loading && subscriptions.any { it.startsWith("https://", true) },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.Default.Refresh, null, modifier = Modifier.size(17.dp))
                    Spacer(Modifier.width(6.dp))
                    Text(if (loading && bulkRefreshTotal > 0) "Обновление ${bulkRefreshProgress}/${bulkRefreshTotal}" else "Обновить все HTTPS-подписки")
                }
                if (loading && bulkRefreshTotal > 0) {
                    LinearProgressIndicator(
                        progress = { if (bulkRefreshTotal == 0) 0f else bulkRefreshProgress.toFloat() / bulkRefreshTotal },
                        modifier = Modifier.fillMaxWidth()
                    )
                }
                if (bulkRefreshSummary.isNotBlank()) {
                    Text(bulkRefreshSummary, color = Muted, style = MaterialTheme.typography.bodySmall)
                }
                subscriptions.forEach { url ->
                    val isExpanded = expandedSubscription == url
                    val linkedProfiles = subscriptionProfiles[url].orEmpty()
                    val subscriptionKey = com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)
                    val isRemoteSubscription = url.startsWith("https://", true)
                    val linkedGroups = remember(url, profiles, sourceRefreshRequest) {
                        SingBoxConfigImporter.decodeGroups(subscriptionPrefs.getString("groups_$subscriptionKey", null))
                    }
                    val showLinkedGroups = linkedGroups.isNotEmpty() && url !in flatProfileUrls
                    val presentation = remember(linkedProfiles, linkedGroups, showLinkedGroups, currentProfileIdentities) {
                        subscriptionListPresentation(linkedProfiles, linkedGroups, showLinkedGroups, currentProfileIdentities)
                    }
                    val linkedProviderOrder = subscriptionPrefs.getString("provider_order_$subscriptionKey", null)
                    val linkedSortMode = context.getSharedPreferences("vento_home_layout", Context.MODE_PRIVATE)
                        .getInt("sort_$subscriptionKey", subscriptionPrefs.getInt("provider_sort_$subscriptionKey", 0))
                    val orderedLinkedProfiles = remember(linkedProfiles, pingResults, linkedSortMode, subscriptionPingRunning) {
                        when (linkedSortMode) {
                            1 -> linkedProfiles.sortedBy { it.name.lowercase() }
                            2 -> if (subscriptionPingRunning) linkedProfiles else profilesByPing(linkedProfiles, pingResults)
                            else -> linkedProfiles
                        }
                    }
                    val orderedPresentation = remember(orderedLinkedProfiles, linkedGroups, showLinkedGroups, currentProfileIdentities) {
                        subscriptionListPresentation(orderedLinkedProfiles, linkedGroups, showLinkedGroups, currentProfileIdentities)
                    }
                    val linkedRows = remember(linkedProfiles, linkedGroups, orderedLinkedProfiles, orderedPresentation, linkedProviderOrder, linkedSortMode, currentProfileIdentities) {
                        val providerRows = logicalSubscriptionRows(linkedProfiles,
                            subscriptionListPresentation(linkedProfiles, linkedGroups, true, currentProfileIdentities), linkedProviderOrder)
                        val visibleRows = logicalSubscriptionRows(orderedLinkedProfiles, orderedPresentation,
                            linkedProviderOrder.takeIf { linkedSortMode == 0 })
                        if (linkedSortMode == 0) visibleRows else orderNetworkRows(providerRows, visibleRows, openedHomeAutoScope(url, providerRows, true, emptyList()))
                    }
                    val updatedAt = subscriptionPrefs.getLong("updated_$subscriptionKey", 0L)
                    val upload = if (subscriptionPrefs.contains("upload_$subscriptionKey")) subscriptionPrefs.getLong("upload_$subscriptionKey", 0L) else null
                    val download = if (subscriptionPrefs.contains("download_$subscriptionKey")) subscriptionPrefs.getLong("download_$subscriptionKey", 0L) else null
                    val total = if (subscriptionPrefs.contains("total_$subscriptionKey")) subscriptionPrefs.getLong("total_$subscriptionKey", 0L) else null
                    val expiresAt = if (subscriptionPrefs.contains("expire_$subscriptionKey")) subscriptionPrefs.getLong("expire_$subscriptionKey", 0L) else null
                    val providerTitle = subscriptionPrefs.getString("title_$subscriptionKey", null)?.takeIf { it.isNotBlank() }
                    val providerDescription = subscriptionPrefs.getString("description_$subscriptionKey", null)?.takeIf { it.isNotBlank() }
                    val deviceLimitMessage = subscriptionPrefs.getString("device_limit_message_$subscriptionKey", null)?.takeIf { it.isNotBlank() }
                    val subExpireEnabled = subscriptionPrefs.getBoolean("sub_expire_$subscriptionKey", false)
                    val subExpireLink = subscriptionPrefs.getString("sub_expire_link_$subscriptionKey", null)
                    val subInfoText = subscriptionPrefs.getString("sub_info_text_$subscriptionKey", null)?.takeIf { it.isNotBlank() && it != "0" }
                    val subInfoButtonText = subscriptionPrefs.getString("sub_info_button_text_$subscriptionKey", null)?.takeIf { it.isNotBlank() }
                    val subInfoButtonLink = subscriptionPrefs.getString("sub_info_button_link_$subscriptionKey", null)
                    val renewLink = subExpireLink ?: subscriptionPrefs.getString("renew_$subscriptionKey", null)
                    val webPageLink = subscriptionPrefs.getString("webpage_$subscriptionKey", null)
                    val supportLink = subscriptionPrefs.getString("support_$subscriptionKey", null)
                    Card(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(16.dp),
                        colors = CardDefaults.cardColors(containerColor = Color(0xFF17243A)),
                        border = androidx.compose.foundation.BorderStroke(1.dp, if (isExpanded) Accent.copy(alpha = 0.65f) else Color(0xFF2A3953))
                    ) {
                        Column(Modifier.padding(horizontal = 10.dp, vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Icon(Icons.Default.RssFeed, null, tint = Accent, modifier = Modifier.size(18.dp))
                                Spacer(Modifier.width(7.dp))
                                Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                    Text(providerTitle ?: if (isRemoteSubscription) url.substringAfter("://").substringBefore('/').substringBefore('?').take(38) else "Импортированный JSON", color = Color.White, fontWeight = FontWeight.SemiBold, maxLines = 1, style = MaterialTheme.typography.bodyMedium)
                                    Text("${linkedRows.size} записей · ${if (isRemoteSubscription) "HTTPS-подписка" else "локальный JSON"}", color = Muted, style = MaterialTheme.typography.labelSmall)
                                }
                                IconButton(onClick = { expandedSubscription = if (isExpanded) null else url }) {
                                    Icon(if (isExpanded) Icons.Default.ExpandLess else Icons.Default.ExpandMore, "Развернуть серверы", tint = Color.White)
                                }
                            }
                            Column(Modifier.fillMaxWidth().padding(horizontal = 4.dp), verticalArrangement = Arrangement.spacedBy(5.dp)) {
                                Text(
                                    if (updatedAt > 0L) "Обновлено: ${java.text.DateFormat.getDateTimeInstance().format(java.util.Date(updatedAt))}" else "Подписка ещё не обновлялась",
                                    color = Muted, style = MaterialTheme.typography.labelSmall
                                )
                                if (total != null && total > 0L) {
                                    val used = (upload ?: 0L) + (download ?: 0L)
                                    val fraction = (used.toFloat() / total.toFloat()).coerceIn(0f, 1f)
                                    LinearProgressIndicator(progress = { fraction }, modifier = Modifier.fillMaxWidth())
                                }
                                Text("Трафик: ${providerTrafficLabel(upload, download, total)}", color = Color.White, style = MaterialTheme.typography.labelSmall)
                                if (expiresAt != null && expiresAt > 0L) {
                                    val expiryDate = java.util.Date(expiresAt * 1000L)
                                    val daysLeft = ((expiresAt * 1000L - System.currentTimeMillis()) / 86_400_000L)
                                    Text(
                                        "Истекает: ${java.text.DateFormat.getDateInstance().format(expiryDate)} · ${if (daysLeft >= 0) "осталось $daysLeft дн." else "срок истёк"}",
                                        color = if (daysLeft >= 0) Muted else Color(0xFFFF9A9A),
                                        style = MaterialTheme.typography.labelSmall
                                    )
                                } else {
                                    Text("Срок действия: провайдер не передал дату окончания", color = Muted, style = MaterialTheme.typography.labelSmall)
                                }
                                val nowSeconds = System.currentTimeMillis() / 1000L
                                val secondsToExpire = expiresAt?.minus(nowSeconds)
                                val expiryNoticeActive = subExpireEnabled && secondsToExpire != null && secondsToExpire <= 3L * 86400L
                                if (expiryNoticeActive) {
                                    val expired = secondsToExpire!! <= 0L
                                    val days = kotlin.math.ceil(secondsToExpire!!.coerceAtLeast(0L) / 86400.0).toInt()
                                    Text(if (expired) "Подписка закончилась!" else "Подписка заканчивается через $days дн.",
                                        color = Color(0xFFFF9A9A), fontWeight = FontWeight.Bold, style = MaterialTheme.typography.labelSmall)
                                    val actionUrl = renewLink ?: webPageLink ?: supportLink
                                    if (actionUrl != null) {
                                        TextButton(onClick = {
                                            runCatching { context.startActivity(Intent(Intent.ACTION_VIEW, android.net.Uri.parse(actionUrl))) }
                                                .onFailure { message = "Не удалось открыть ссылку провайдера" }
                                        }) { Text("Продлить") }
                                    }
                                }
                                if (!expiryNoticeActive && subInfoText != null) {
                                    val infoColor = when (subscriptionPrefs.getString("sub_info_color_$subscriptionKey", null)) {
                                        "red" -> Color(0xFFFF8B8B)
                                        "green" -> Color(0xFF75D9A5)
                                        else -> Color(0xFF8DBBFF)
                                    }
                                    Text(subInfoText, color = infoColor, style = MaterialTheme.typography.bodySmall)
                                    if (subInfoButtonText != null && subInfoButtonLink != null) {
                                        TextButton(onClick = {
                                            runCatching { context.startActivity(Intent(Intent.ACTION_VIEW, android.net.Uri.parse(subInfoButtonLink))) }
                                                .onFailure { message = "Не удалось открыть ссылку провайдера" }
                                        }) { Text(subInfoButtonText) }
                                    }
                                }
                                deviceLimitMessage?.let { Text(it, color = Color(0xFFFF9A9A), fontWeight = FontWeight.Bold, style = MaterialTheme.typography.labelSmall) }
                                providerDescription?.let { Text(it, color = Muted, style = MaterialTheme.typography.bodySmall) }
                            }
                            val autoRefreshEnabled = remember(url, profileSettingsRevision, sourceRefreshRequest) {
                                subscriptionPrefs.getBoolean("auto_refresh_$subscriptionKey", true)
                            }
                            val refreshIntervalHours = remember(url, profileSettingsRevision, sourceRefreshRequest) {
                                subscriptionPrefs.getLong("interval_hours_$subscriptionKey", 6L)
                            }
                            val providerIntervalHours = if (subscriptionPrefs.contains("provider_interval_hours_$subscriptionKey")) {
                                subscriptionPrefs.getLong("provider_interval_hours_$subscriptionKey", 6L)
                            } else null
                            Row(
                                modifier = Modifier.fillMaxWidth().padding(horizontal = 2.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(1.dp)) {
                                    Text("Автообновление", color = Color.White, style = MaterialTheme.typography.bodySmall)
                                    Text(
                                        if (providerIntervalHours != null) "Интервал провайдера: $providerIntervalHours ч" else "По умолчанию: 6 ч",
                                        color = Muted, style = MaterialTheme.typography.labelSmall
                                    )
                                }
                                Box {
                                    TextButton(
                                        enabled = isRemoteSubscription,
                                        onClick = { intervalMenuFor = url },
                                        contentPadding = PaddingValues(horizontal = 6.dp, vertical = 2.dp)
                                    ) {
                                        Text("$refreshIntervalHours ч", color = Accent, style = MaterialTheme.typography.labelMedium)
                                        Icon(Icons.Default.ArrowDropDown, null, tint = Accent)
                                    }
                                    DropdownMenu(
                                        expanded = intervalMenuFor == url,
                                        onDismissRequest = { intervalMenuFor = null }
                                    ) {
                                        listOf(1L, 3L, 6L, 12L, 24L).forEach { hours ->
                                            DropdownMenuItem(
                                                text = { Text("Каждые $hours ч") },
                                                onClick = {
                                                    subscriptionPrefs.edit()
                                                        .putBoolean("custom_interval_hours_$subscriptionKey", true)
                                                        .putLong("interval_hours_$subscriptionKey", hours)
                                                        .apply()
                                                    profileSettingsRevision++
                                                    profileUiScope.launch(Dispatchers.IO) {
                                                        com.vento.vpn.platform.SubscriptionAutoRefresh.schedule(context.applicationContext, url, hours)
                                                    }
                                                    intervalMenuFor = null
                                                }
                                            )
                                        }
                                    }
                                }
                                Switch(
                                    enabled = isRemoteSubscription,
                                    checked = autoRefreshEnabled,
                                    onCheckedChange = { enabled ->
                                        subscriptionPrefs.edit().putBoolean("auto_refresh_$subscriptionKey", enabled).apply()
                                        profileSettingsRevision++
                                        profileUiScope.launch(Dispatchers.IO) {
                                            com.vento.vpn.platform.SubscriptionAutoRefresh.schedule(context.applicationContext, url, refreshIntervalHours)
                                        }
                                    }
                                )
                            }
                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                OutlinedButton(
                                    onClick = {
                                        if (!loading) {
                                            loading = true
                                            message = "Обновляю подписку…"
                                            Thread({
                                                val result = runCatching {
                                                    val generation = com.vento.vpn.platform.SubscriptionMutationLock.generation(subscriptionPrefs, url)
                                                    val download = SubscriptionRequestIdentity.load(context, url)
                                                    val fetched = download.fetched
                                                    val parsedSubscription = download.parsed
                                                    val refreshResult = com.vento.vpn.platform.SubscriptionMutationLock.withCurrent(subscriptionPrefs, url, generation) {
                                                         val entries = parsedSubscription.entries
                                                     require(entries.isNotEmpty()) { "Подписка не содержит профилей" }
                                                     val key = com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)
                                                     val previousIds = subscriptionPrefs.getStringSet("profiles_$key", emptySet()).orEmpty()
                                                     val newIds = entries.mapTo(mutableSetOf()) { it.second.identity }
                                                     val otherIds = subscriptionPrefs.getStringSet("urls", emptySet()).orEmpty()
                                                         .asSequence().filter { it != url }
                                                         .flatMap { otherUrl -> subscriptionPrefs.getStringSet("profiles_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, otherUrl)}", emptySet()).orEmpty().asSequence() }
                                                         .toSet()
                                                     val obsoleteIds = previousIds - newIds - otherIds
                                                    val savedProfiles = store.saveAllAndGetProfiles(entries)
                                                    val editor = subscriptionPrefs.edit()
                                                        .putStringSet("profiles_$key", newIds)
                                                        .putString("provider_order_$key", com.vento.vpn.core.profile.encodeProviderOrder(entries, parsedSubscription.providerOrder))
                            .putInt("provider_sort_$key", fetched?.providerSortMode ?: providerSortMode(parsedSubscription.metadata["subscriptions-sort-type"]) ?: 0)
                                                        .putString("profile_names_$key", encodeSubscriptionProfileNames(entries))
                                                        .putString("client_counts_$key", download.counts)
                                                        .putString("client_winner_$key", download.winner)
                                                         .putString("groups_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)}", SingBoxConfigImporter.encodeGroups(parsedSubscription.groups))
                                                        .putString("runtime_policy_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)}", parsedSubscription.runtimePolicy ?: "")
                                                        .putLong("updated_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)}", fetched.fetchedAtEpochMillis)
                                                    fetched.uploadBytes?.let { editor.putLong("upload_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)}", it) } ?: editor.remove("upload_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)}")
                                                    fetched.downloadBytes?.let { editor.putLong("download_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)}", it) } ?: editor.remove("download_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)}")
                                                    fetched.totalBytes?.let { editor.putLong("total_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)}", it) } ?: editor.remove("total_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)}")
                                                    fetched.expiresAtEpochSeconds?.let { editor.putLong("expire_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)}", it) } ?: editor.remove("expire_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)}")
                                                    fetched.title?.let { editor.putString("title_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)}", it) } ?: editor.remove("title_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)}")
                                                    fetched.description?.let { editor.putString("description_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)}", it) } ?: editor.remove("description_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)}")
                                                    fetched.supportUrl?.let { editor.putString("support_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)}", it) } ?: editor.remove("support_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)}")
                                                    fetched?.webPageUrl?.let { editor.putString("webpage_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)}", it) } ?: editor.remove("webpage_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)}")
                                                    fetched?.renewUrl?.let { editor.putString("renew_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)}", it) } ?: editor.remove("renew_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)}")
                                                    fetched?.subExpireEnabled?.let { editor.putBoolean("sub_expire_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)}", it) } ?: editor.remove("sub_expire_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)}")
                                                    fetched?.subExpireButtonLink?.let { editor.putString("sub_expire_link_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)}", it) } ?: editor.remove("sub_expire_link_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)}")
                                                    fetched?.subInfoText?.let { editor.putString("sub_info_text_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)}", it) } ?: editor.remove("sub_info_text_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)}")
                                                    fetched?.subInfoColor?.let { editor.putString("sub_info_color_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)}", it) } ?: editor.remove("sub_info_color_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)}")
                                                    fetched?.subInfoButtonText?.let { editor.putString("sub_info_button_text_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)}", it) } ?: editor.remove("sub_info_button_text_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)}")
                                                    fetched?.subInfoButtonLink?.let { editor.putString("sub_info_button_link_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)}", it) } ?: editor.remove("sub_info_button_link_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)}")
                                                    fetched?.deviceLimitMessage?.let { editor.putString("device_limit_message_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)}", it) } ?: editor.remove("device_limit_message_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)}")
                                                    val providerInterval = fetched.updateIntervalHours
                                                    if (providerInterval != null) {
                                                        editor.putLong("provider_interval_hours_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)}", providerInterval)
                                                        if (!subscriptionPrefs.contains("custom_interval_hours_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)}")) {
                                                            editor.putLong("interval_hours_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)}", providerInterval)
                                                        }
                                                    } else if (!subscriptionPrefs.contains("custom_interval_hours_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)}")) {
                                                        editor.remove("provider_interval_hours_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)}")
                                                        editor.putLong("interval_hours_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)}", 6L)
                                                    }
                                                    check(editor.commit()) { "Не удалось сохранить список серверов подписки" }
                                                     val refreshedProfiles = if (obsoleteIds.isNotEmpty()) {
                                                         store.removeAll(profilesToRemoveAfterSubscriptionRefresh(savedProfiles, obsoleteIds, newIds, otherIds))
                                                         store.profiles()
                                                     } else savedProfiles
                                                     com.vento.vpn.platform.SubscriptionAutoRefresh.schedule(context, url, fetched.updateIntervalHours)
                                                     ImportResult(subscriptions, entries.size, refreshedProfiles, store.selected()?.identity, url)
                                                    }
                                                    refreshResult
                                                }
                                                Handler(Looper.getMainLooper()).post {
                                                    loading = false
                                                    result.onSuccess {
                                                        profiles = it.profiles
                                                        selectedKey = it.selectedKey
                                                        message = "Подписка обновлена: ${it.count} профилей"
                                                    }.onFailure { message = it.message ?: "Ошибка обновления подписки" }
                                                }
                                            }, "Vento-subscription-refresh").start()                                        }
                                    },
                                    enabled = !loading && isRemoteSubscription,
                                    modifier = Modifier.weight(1f).heightIn(min = 34.dp),
                                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 3.dp)
                                ) {
                                    Icon(Icons.Default.Refresh, null, modifier = Modifier.size(17.dp))
                                    Spacer(Modifier.width(5.dp))
                                    Text(if (isRemoteSubscription) "Обновить" else "Только локальный файл")
                                }
                                OutlinedButton(
                                    onClick = { pendingDeleteSubscription = url },
                                    enabled = !loading,
                                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 3.dp),
                                    colors = ButtonDefaults.outlinedButtonColors(contentColor = Color(0xFFFF9A9A))
                                ) {
                                    Icon(Icons.Default.DeleteOutline, null, modifier = Modifier.size(17.dp))
                                    Spacer(Modifier.width(5.dp))
                                    Text("Удалить")
                                }
                            }
                            if (isExpanded) {
                                Column(verticalArrangement = Arrangement.spacedBy(7.dp)) {
                                    HorizontalDivider(color = Color(0xFF30415D))
                                    if (linkedGroups.isNotEmpty()) {
                                        TextButton(onClick = {
                                            flatProfileUrls = if (showLinkedGroups) flatProfileUrls + url else flatProfileUrls - url
                                        }) { Text(if (showLinkedGroups) "Физические узлы" else "Список провайдера") }
                                    }
                                    if (linkedProfiles.isEmpty()) {
                                        Text("Серверы пока не загружены. Нажмите «Обновить».", color = Muted, style = MaterialTheme.typography.bodySmall)
                                    } else {
                                        LazyColumn(
                                            modifier = Modifier.fillMaxWidth().heightIn(max = 420.dp),
                                            verticalArrangement = Arrangement.spacedBy(6.dp)
                                        ) {
                                            items(linkedRows, key = { it.key }) { row ->
                                                when (row) {
                                                    is SubscriptionServerRow.Auto -> {
                                                        val group = row.presented.group
                                                        val primary = row.presented.primaryMember()
                                                        val members = row.presented.members
                                                        Row(
                                                            Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp))
                                                                .clickable(enabled = !group.isHeader() && primary != null) {
                                                                    if (group.isAutomatic()) onAutoGroupSelected(url, members.map { it.identity }.toSet())
                                                                    else primary?.let { profile ->
                                                                        Thread({
                                                                            val saved = runCatching { store.select(profile) }
                                                                            Handler(Looper.getMainLooper()).post {
                                                                                saved.onSuccess {
                                                                                    selectedKey = profile.identity
                                                                                    message = "Выбран сервер: ${group.name}"
                                                                                }.onFailure { message = "Не удалось выбрать сервер" }
                                                                            }
                                                                        }, "Vento-profile-select").start()
                                                                    }
                                                                }.padding(horizontal = 10.dp, vertical = 7.dp),
                                                            verticalAlignment = Alignment.CenterVertically
                                                        ) {
                                                            Column(Modifier.weight(1f)) {
                                                                Text(group.name, color = if (group.isHeader()) Muted else Color.White, fontWeight = FontWeight.SemiBold)
                                                                if (!group.isHeader() && primary != null) CompactServerMeta(primary)
                                                                group.description?.takeIf { it.isNotBlank() && it != group.name }?.let {
                                                                    Text(it, color = Muted, style = MaterialTheme.typography.labelSmall)
                                                                }
                                                            }
                                                            if (group.isAutomatic()) Icon(Icons.Default.AutoAwesome, "Автовыбор", tint = Accent, modifier = Modifier.size(19.dp))
                                                            else if (!group.isHeader() && primary != null) {
                                                                val ping = pingResults[primary.identity]
                                                                PingQualityBars(ping)
                                                                Spacer(Modifier.width(4.dp))
                                                                Text(pingDisplayLabel(ping), color = if (ping == null) Muted else Color.White, style = MaterialTheme.typography.labelSmall)
                                                            }
                                                        }
                                                    }
                                                    is SubscriptionServerRow.Node -> {
                                                        val profile = row.profile
                                                val transport = remember(profile) { profile.transportLabel() }
                                                val details = remember(profile) { profile.serverDetails() }
                                            val ping = pingResults[profile.identity]
                                            Card(
                                                onClick = {
                                                    message = "Сохраняю выбранный сервер…"
                                                    Thread({
                                                        val saved = runCatching { store.select(profile) }
                                                        Handler(Looper.getMainLooper()).post {
                                                            saved.onSuccess {
                                                                selectedKey = profile.identity
                                                                message = "Выбран сервер: ${profile.name}"
                                                            }.onFailure { message = "Не удалось сохранить выбор: ${it.message}" }
                                                        }
                                                    }, "Vento-profile-select").start()
                                                },
                                                modifier = Modifier.fillMaxWidth(),
                                                shape = RoundedCornerShape(14.dp),
                                                colors = CardDefaults.cardColors(containerColor = if (selectedKey == profile.identity) Color(0xFF263B59) else Color(0xFF101B2D))
                                            ) {
                                                Row(Modifier.fillMaxWidth().padding(11.dp), verticalAlignment = Alignment.CenterVertically) {
                                                    Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                                                        Text(profile.displayServerTitle(), color = Color.White, fontWeight = FontWeight.SemiBold)
                                                        Text("${profile.server}:${profile.port} · ${profile.protocol} · $transport", color = Muted, style = MaterialTheme.typography.labelSmall)
                                                        Text(details, color = Muted, style = MaterialTheme.typography.labelSmall, maxLines = 2)
                                                    }
                                                    Column(horizontalAlignment = Alignment.End, verticalArrangement = Arrangement.spacedBy(3.dp)) {
                                                        Icon(if (selectedKey == profile.identity) Icons.Default.CheckCircle else Icons.Default.Dns, null, tint = if (selectedKey == profile.identity) Color(0xFF62E0CF) else Accent)
                                                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                                                            PingQualityBars(ping)
                                                            Text(pingDisplayLabel(ping), color = if (ping == null) Muted else Color.White, style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.Medium)
                                                        }
                                                    }
                                                }
                                            }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            Text(message, color = Muted, style = MaterialTheme.typography.bodySmall)
        }

        if (!profilesLoaded) {
            PanelCard {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Default.HourglassEmpty, contentDescription = "Загрузка", tint = Accent, modifier = Modifier.size(22.dp))
                    Spacer(Modifier.width(10.dp))
                    Text("Загружаю сохранённые профили…", color = Muted)
                }
            }
        } else if (profiles.isEmpty()) {
            PanelCard {
                Icon(Icons.Default.FolderOpen, null, tint = Accent, modifier = Modifier.size(30.dp))
                Text("Профилей пока нет", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
                Text("Добавьте ссылку VLESS, VMess или Trojan. Записи с неподдерживаемыми параметрами не будут сохранены.", color = Muted)
            }
        } else {
            if (standaloneProfiles.isNotEmpty()) {
            Text("Отдельные профили · ${standaloneProfiles.size}", color = Muted, style = MaterialTheme.typography.labelLarge)
            LazyColumn(
                modifier = Modifier.fillMaxWidth().heightIn(max = 420.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                items(standaloneProfiles, key = { it.identity }) { profile ->
                    val key = profile.identity
                    Card(
                        onClick = {
                            message = "Сохраняю выбранный профиль…"
                            Thread({
                                val saved = runCatching { store.select(profile) }
                                Handler(Looper.getMainLooper()).post {
                                    saved.onSuccess {
                                        selectedKey = key
                                        message = "Выбран профиль: ${profile.name} (${profile.protocol})"
                                    }.onFailure { message = "Не удалось сохранить выбор: ${it.message}" }
                                }
                            }, "Vento-profile-select").start()
                        },
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(16.dp),
                        colors = CardDefaults.cardColors(
                            containerColor = if (selectedKey == key) Color(0xFF243451) else Panel
                        )
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth().padding(13.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                Text(profile.displayServerTitle(), color = Color.White, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                                CompactServerMeta(profile)
                                profile.description?.takeIf { it.isNotBlank() }?.let {
                                    Text(it, color = Accent, style = MaterialTheme.typography.labelSmall, maxLines = 1)
                                }
                                if (selectedKey == key) Text("Активный профиль", color = Color(0xFF62E0CF), style = MaterialTheme.typography.labelSmall)
                            }
                            TextButton(onClick = {
                                message = "Удаляю профиль…"
                                Thread({
                                    val removed = runCatching {
                                        store.remove(profile)
                                        store.profiles() to store.selected()?.identity
                                    }
                                    Handler(Looper.getMainLooper()).post {
                                        removed.onSuccess {
                                            profiles = it.first
                                            selectedKey = it.second
                                            message = "Профиль удалён"
                                        }.onFailure { message = "Не удалось удалить профиль: ${it.message}" }
                                    }
                                }, "Vento-profile-remove").start()
                            }) { Text("Удалить", color = Color(0xFFFF9A9A)) }
                        }
                    }
                }
            }
            }
        }
    }
    }
    pendingDeleteSubscription?.let { url ->
        val linkedIds = subscriptionProfileIds(url)
        val alsoLinkedElsewhere = subscriptions.filterNot { it == url }
            .flatMap { subscriptionProfileIds(it) }.toSet()
        val linked = profilesToRemoveAfterSubscriptionRefresh(profiles, linkedIds, emptySet(), alsoLinkedElsewhere)
        AlertDialog(
            onDismissRequest = { if (!loading) pendingDeleteSubscription = null },
            title = { Text("Удалить подписку?") },
            text = { Text("Будет удалена ссылка и ${linked.size} серверов, которые не используются другими подписками. Общие серверы и отдельные профили останутся.") },
            confirmButton = {
                TextButton(enabled = !loading, onClick = {
                    loading = true
                    Thread({
                        val result = runCatching {
                            synchronized(com.vento.vpn.platform.SubscriptionMutationLock.lock) {
                                // The displayed ownership set can become stale while this dialog is open.
                                val currentUrls = subscriptionPrefs.getStringSet("urls", emptySet()).orEmpty()
                                val key = com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)
                                val currentLinkedIds = subscriptionPrefs.getStringSet("profiles_$key", emptySet()).orEmpty()
                                val currentOtherIds = currentUrls.asSequence().filterNot { it == url }
                                    .flatMap { otherUrl -> subscriptionPrefs.getStringSet("profiles_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, otherUrl)}", emptySet()).orEmpty().asSequence() }
                                    .toSet()
                                val currentProfiles = store.profiles()
                                val currentLinked = profilesToRemoveAfterSubscriptionRefresh(
                                    currentProfiles, currentLinkedIds, emptySet(), currentOtherIds
                                )
                                val next = currentUrls.filterNot { it == url }
                                val editor = subscriptionPrefs.edit().putStringSet("urls", next.toSet())
                                listOf(
                                    "profiles_", "provider_order_", "provider_sort_", "presentation_schema_", "presentation_attempt_", "profile_names_", "client_counts_", "client_winner_", "client_mode_", "groups_", "runtime_policy_", "updated_", "upload_", "download_",
                                    "total_", "expire_", "title_", "description_", "support_", "webpage_", "renew_",
                                    "sub_expire_", "sub_expire_link_", "sub_info_text_", "sub_info_color_",
                                    "sub_info_button_text_", "sub_info_button_link_", "device_limit_message_",
                                    "provider_interval_hours_", "interval_hours_", "auto_refresh_", "custom_interval_hours_",
                                    "local_group_", "initial_ping_pending_", "custom_title_", "selected_profile_"
                                ).forEach { prefix -> editor.remove(prefix + key) }
                                if (subscriptionPrefs.getString("home_expanded_subscription", null) == url) {
                                    editor.putString("home_expanded_subscription", next.firstOrNull())
                                }
                                if (subscriptionPrefs.getString("home_last_selected_subscription", null) == url) {
                                    editor.remove("home_last_selected_subscription")
                                }
                                check(editor.commit())
                                com.vento.vpn.platform.SubscriptionMutationLock.invalidate(subscriptionPrefs, url)
                                store.removeAll(currentLinked)
                                com.vento.vpn.platform.SubscriptionAutoRefresh.cancel(context, url)
                                next to (store.profiles() to store.selected()?.identity)
                            }
                        }
                        Handler(Looper.getMainLooper()).post {
                            loading = false
                            result.onSuccess {
                                subscriptions = it.first
                                profiles = it.second.first
                                selectedKey = it.second.second
                                if (expandedSubscription == url) expandedSubscription = null
                                pendingDeleteSubscription = null
                                message = "Подписка и её серверы удалены"
                            }.onFailure { message = "Не удалось удалить подписку: ${it.message}" }
                        }
                    }, "Vento-subscription-delete").start()
                }) { Text("Удалить", color = Color(0xFFFF9A9A)) }
            },
            dismissButton = {
                TextButton(onClick = { pendingDeleteSubscription = null }, enabled = !loading) { Text("Отмена") }
            }
        )
    }
    }
}

@Composable
private fun StatTile(title: String, value: String, modifier: Modifier = Modifier) {
    Card(modifier = modifier, colors = CardDefaults.cardColors(containerColor = Color(0xFF17243A))) {
        Column(Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
            Text(value, color = Color.White, fontWeight = FontWeight.Bold, style = MaterialTheme.typography.titleMedium)
            Text(title, color = Muted, style = MaterialTheme.typography.labelSmall, maxLines = 2)
        }
    }
}

private fun VpnProfile.protocolDisplayName(): String = when (this) {
    is VlessVpnProfile -> "VLESS"
    is VmessProfile -> "VMess"
    is TrojanProfile -> "Trojan"
    is ShadowsocksProfile -> "Shadowsocks"
    is HysteriaProfile -> "Hysteria"
    is Hysteria2Profile -> "Hysteria2"
    is TuicProfile -> "TUIC"
    is WireGuardProfile -> if (amneziaOptions.isEmpty()) "WireGuard" else "AmneziaWG"
    is SimpleProxyProfile -> if (proxyType == "socks") "SOCKS5" else "HTTP"
}

// Labels are static and shared by many rows; keep a bounded cache across LazyColumn recycling.
private val compactMetaCache by lazy { android.util.LruCache<Pair<String, String>, AnnotatedString>(128) }

@Composable
private fun CompactServerMeta(profile: VpnProfile, modifier: Modifier = Modifier) {
    val protocol = profile.protocolDisplayName()
    val transport = profile.transportLabel()
    val annotated = remember(protocol, transport) {
        val key = protocol to transport
        compactMetaCache.get(key) ?: buildCompactMeta(protocol, transport).also { compactMetaCache.put(key, it) }
    }
    Text(
        text = annotated,
        modifier = modifier,
        style = MaterialTheme.typography.bodySmall,
        fontWeight = FontWeight.SemiBold,
        maxLines = 1
    )
}

private fun buildCompactMeta(protocol: String, transport: String): AnnotatedString {
    val parts = (listOf(protocol) + transport.split(" · ").map { it.trim() }.filter { it.isNotBlank() })
        .distinctBy { it.lowercase() }
    return androidx.compose.ui.text.buildAnnotatedString {
        parts.forEachIndexed { index, part ->
            if (index > 0) {
                pushStyle(androidx.compose.ui.text.SpanStyle(color = Color(0xFF8293A9)))
                append(" · ")
                pop()
            }
            val tint = when (part.uppercase()) {
                "VLESS" -> Color(0xFF8FE0B2)
                "VMESS" -> Color(0xFFFFD18A)
                "TROJAN" -> Color(0xFFFFAD91)
                "SHADOWSOCKS" -> Color(0xFF83DCC4)
                "HYSTERIA" -> Color(0xFFA9D7E8)
                "HYSTERIA2" -> Color(0xFFC2D99A)
                "TUIC" -> Color(0xFFF0B0B9)
                "WIREGUARD", "AMNEZIAWG" -> Color(0xFF9FE0A8)
                "REALITY" -> Color(0xFF82DCC8)
                "TLS" -> Color(0xFFF3D28D)
                "WS" -> Color(0xFF9DD6B8)
                "GRPC" -> Color(0xFFB8CDA3)
                "XHTTP", "HTTP", "HTTPUPGRADE" -> Color(0xFFB6D3E5)
                "UDP", "QUIC" -> Color(0xFFE6B77D)
                "TCP" -> Color(0xFFC5D0DF)
                else -> Color(0xFFD0DCEB)
            }
            pushStyle(androidx.compose.ui.text.SpanStyle(color = tint, fontWeight = FontWeight.SemiBold))
            append(part)
            pop()
        }
    }
}

private fun VpnProfile.compactServerMeta(): String {
    val transportParts = transportLabel().split(" · ").map { it.trim() }.filter { it.isNotBlank() }
    val parts = listOf(protocolDisplayName()) + transportParts
    return parts.distinctBy { it.lowercase() }.joinToString(" · ")
}

private fun VpnProfile.displayServerTitle(): String {
    val label = name.trim()
    return label.ifBlank { server }
}

private fun VpnProfile.transportLabel(): String = when (this) {
    is VlessVpnProfile -> "${value.network.uppercase()} · ${value.security.uppercase()}"
    is VmessProfile -> "${network.uppercase()} · ${if (tls) "TLS" else "без TLS"}"
    is TrojanProfile -> "${network.uppercase()} · ${if (tlsEnabled) "TLS" else "без TLS"}"
    is ShadowsocksProfile -> method.uppercase()
    is HysteriaProfile -> "UDP · QUIC"
    is Hysteria2Profile -> "UDP · QUIC"
    is TuicProfile -> "UDP · QUIC"
    is WireGuardProfile -> if (amneziaOptions.isEmpty()) "WireGuard · UDP" else "AmneziaWG · UDP"
    is SimpleProxyProfile -> "TCP"
}

private fun VpnProfile.serverDetails(): String = when (this) {
    is VlessVpnProfile -> buildList {
        add("UUID: ${value.id.take(8)}…")
        value.serverName?.takeIf(String::isNotBlank)?.let { add("SNI: $it") }
        value.path?.takeIf(String::isNotBlank)?.let { add("Путь: $it") }
        value.hostHeader?.takeIf(String::isNotBlank)?.let { add("Host: $it") }
    }.joinToString(" · ")
    is VmessProfile -> buildList {
        add("Шифрование: $cipher")
        add("AlterID: $alterId")
        serverName?.takeIf(String::isNotBlank)?.let { add("SNI: $it") }
        host?.takeIf(String::isNotBlank)?.let { add("Host: $it") }
        path?.takeIf(String::isNotBlank)?.let { add("Путь: $it") }
        serviceName?.takeIf(String::isNotBlank)?.let { add("gRPC: $it") }
    }.joinToString(" · ")
    is TrojanProfile -> buildList {
        add("Пароль: сохранён")
        serverName?.takeIf(String::isNotBlank)?.let { add("SNI: $it") }
        host?.takeIf(String::isNotBlank)?.let { add("Host: $it") }
        path?.takeIf(String::isNotBlank)?.let { add("Путь: $it") }
        serviceName?.takeIf(String::isNotBlank)?.let { add("gRPC: $it") }
    }.joinToString(" · ")
    is ShadowsocksProfile -> "Метод: $method · пароль сохранён"
    is HysteriaProfile -> buildList {
        add("Hysteria · auth сохранён")
        serverName?.takeIf(String::isNotBlank)?.let { add("SNI: $it") }
        obfs?.takeIf(String::isNotBlank)?.let { add("Obfs: $it") }
    }.joinToString(" · ")
    is Hysteria2Profile -> buildList {
        add("Hysteria2 · пароль сохранён")
        serverName?.takeIf(String::isNotBlank)?.let { add("SNI: $it") }
        obfs?.takeIf(String::isNotBlank)?.let { add("Obfs: $it") }
    }.joinToString(" · ")
    is TuicProfile -> buildList {
        add("TUIC · UUID и пароль сохранены")
        add("Congestion: $congestionControl")
        serverName?.takeIf(String::isNotBlank)?.let { add("SNI: $it") }
    }.joinToString(" · ")
    is WireGuardProfile -> buildList {
        add("PrivateKey: сохранён")
        add("PublicKey: сохранён")
        add("Адрес: ${addresses.joinToString()}")
        add("AllowedIPs: ${allowedIps.joinToString()}")
        if (amneziaOptions.isNotEmpty()) add("Параметры AmneziaWG: ${amneziaOptions.size}")
    }.joinToString(" · ")
    is SimpleProxyProfile -> if (username != null || password != null) "Авторизация: сохранена" else "Без авторизации"
}

private data class LaunchableApp(val packageName: String, val label: String)

@Suppress("DEPRECATION")
private fun loadLaunchableApps(context: Context): List<LaunchableApp> {
    val launcherIntent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
    return context.packageManager.queryIntentActivities(launcherIntent, 0)
        .mapNotNull { resolved ->
            val activity = resolved.activityInfo ?: return@mapNotNull null
            LaunchableApp(activity.packageName, resolved.loadLabel(context.packageManager).toString())
        }
        .distinctBy { it.packageName }
        .sortedBy { it.label.lowercase() }
}

@Composable
fun RoutingHub(modifier: Modifier) {
    val context = LocalContext.current
    val store = remember { AppRoutingStore(context) }
    var apps by remember(context) { mutableStateOf(emptyList<LaunchableApp>()) }
    var appsLoading by remember(context) { mutableStateOf(true) }
    LaunchedEffect(context) {
        apps = withContext(Dispatchers.IO) { runCatching { loadLaunchableApps(context) }.getOrDefault(emptyList()) }
        appsLoading = false
    }
    var settings by remember { mutableStateOf(store.load()) }
    var message by remember { mutableStateOf("Изменения сохраняются и применяются при следующем запуске VPN.") }
    var appSearch by remember { mutableStateOf("") }
    var proxyCidrText by remember { mutableStateOf(settings.proxyCidrs.joinToString("\n")) }
    var directCidrText by remember { mutableStateOf(settings.directCidrs.joinToString("\n")) }
    val filteredApps = remember(apps, appSearch) {
        val query = appSearch.trim()
        if (query.isEmpty()) apps else apps.filter {
            it.label.contains(query, ignoreCase = true) ||
                it.packageName.contains(query, ignoreCase = true)
        }
    }

    fun save(next: AppRoutingSettings) {
        settings = next
        store.save(next)
        message = "Сохранено. Переподключите VPN, чтобы применить новые правила."
    }

    fun updateVisibleApps(select: Boolean) {
        val nextPackages = settings.packages.toMutableSet()
        filteredApps.forEach { app ->
            if (select) nextPackages.add(app.packageName) else nextPackages.remove(app.packageName)
        }
        save(settings.copy(packages = nextPackages))
    }

    ScreenColumn(modifier) {
        Header("Маршрутизация", "Выберите приложения, трафик которых проходит через VPN")
        PanelCard {
            Text("Режим маршрутизации", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                FilterChip(
                    selected = settings.mode == AppRoutingMode.ALL,
                    onClick = { save(settings.copy(mode = AppRoutingMode.ALL)) },
                    label = { Text("Все") }
                )
                FilterChip(
                    selected = settings.mode == AppRoutingMode.INCLUDE,
                    onClick = { save(settings.copy(mode = AppRoutingMode.INCLUDE)) },
                    label = { Text("Белый список") }
                )
                FilterChip(
                    selected = settings.mode == AppRoutingMode.EXCLUDE,
                    onClick = { save(settings.copy(mode = AppRoutingMode.EXCLUDE)) },
                    label = { Text("Чёрный список") }
                )
            }
            Text(
                when (settings.mode) {
                    AppRoutingMode.ALL -> "Весь трафик приложений направляется через VPN."
                    AppRoutingMode.INCLUDE -> "Через VPN идут только отмеченные приложения."
                    AppRoutingMode.EXCLUDE -> "Через VPN идут все приложения, кроме отмеченных."
                },
                color = Muted,
                style = MaterialTheme.typography.bodySmall
            )
            Text("Выбрано: ${settings.packages.size} · найдено приложений: ${apps.size}", color = Accent, style = MaterialTheme.typography.labelMedium)
            Text(message, color = Muted, style = MaterialTheme.typography.bodySmall)
        }
        PanelCard {
            Text("Маршрутизация по IP / CIDR", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
            Text("Укажите подсети через VPN или напрямую. Поддерживаются IPv4 и IPv6, по одной записи на строку.", color = Muted, style = MaterialTheme.typography.bodySmall)
            OutlinedTextField(
                value = proxyCidrText,
                onValueChange = { raw ->
                    proxyCidrText = raw
                    runCatching { CidrRouting.parseLines(raw) }.onSuccess {
                        save(settings.copy(proxyCidrs = it))
                    }.onFailure { message = it.message ?: "Некорректный CIDR" }
                },
                modifier = Modifier.fillMaxWidth(),
                minLines = 2,
                maxLines = 5,
                label = { Text("Подсети через VPN") },
                supportingText = { Text("Например: 10.20.0.0/16 или 2001:db8::/32") }
            )
            OutlinedTextField(
                value = directCidrText,
                onValueChange = { raw ->
                    directCidrText = raw
                    runCatching { CidrRouting.parseLines(raw) }.onSuccess {
                        save(settings.copy(directCidrs = it))
                    }.onFailure { message = it.message ?: "Некорректный CIDR" }
                },
                modifier = Modifier.fillMaxWidth(),
                minLines = 2,
                maxLines = 5,
                label = { Text("Подсети напрямую (в обход VPN)") },
                supportingText = { Text("Например: 192.168.0.0/16 или fd00::/8") }
            )
            Text("При совпадении подсетей приоритет у правила «напрямую». Остальной трафик идёт по основному режиму VPN.", color = Muted, style = MaterialTheme.typography.bodySmall)
            Text(message, color = Muted, style = MaterialTheme.typography.bodySmall)
        }
        PanelCard {
            Text("Приложения", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
            OutlinedTextField(
                value = appSearch,
                onValueChange = { appSearch = it },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
                label = { Text("Поиск приложения или package name") },
                leadingIcon = { Icon(Icons.Default.Search, contentDescription = null) },
                trailingIcon = {
                    if (appSearch.isNotEmpty()) {
                        IconButton(onClick = { appSearch = "" }) {
                            Icon(Icons.Default.Close, contentDescription = "Очистить поиск")
                        }
                    }
                }
            )
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text("${filteredApps.size} из ${apps.size}", color = Muted, style = MaterialTheme.typography.labelSmall, modifier = Modifier.weight(1f))
                TextButton(onClick = { updateVisibleApps(true) }, enabled = filteredApps.isNotEmpty()) {
                    Text("Выбрать всё")
                }
                TextButton(onClick = { updateVisibleApps(false) }, enabled = filteredApps.any { it.packageName in settings.packages }) {
                    Text("Снять выбор")
                }
            }
            if (appsLoading) {
                Text("Загрузка списка приложений…", color = Muted, style = MaterialTheme.typography.bodySmall)
            } else if (apps.isEmpty()) {
                Text("Android не вернул список приложений с ярлыками запуска.", color = Muted)
            } else {
                LazyColumn(
                    modifier = Modifier.fillMaxWidth().heightIn(max = 300.dp),
                    verticalArrangement = Arrangement.spacedBy(2.dp)
                ) {
                    items(filteredApps, key = { it.packageName }) { app ->
                        Row(
                            modifier = Modifier.fillMaxWidth().padding(vertical = 5.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                Text(app.label, fontWeight = FontWeight.Medium)
                                Text(app.packageName, color = Muted, style = MaterialTheme.typography.labelSmall)
                            }
                            Checkbox(
                                checked = app.packageName in settings.packages,
                                onCheckedChange = { checked ->
                                    val nextPackages = settings.packages.toMutableSet().apply {
                                        if (checked) add(app.packageName) else remove(app.packageName)
                                    }
                                    save(settings.copy(packages = nextPackages))
                                }
                            )
                        }
                        Divider(color = Color(0xFF26334A))
                    }
                }
                if (filteredApps.isEmpty() && apps.isNotEmpty()) {
                    Text("По запросу ничего не найдено.", color = Muted, style = MaterialTheme.typography.bodySmall)
                }
            }
        }
        Text("Android применяет белый/чёрный список при создании TUN. Изменение списка во время активного туннеля не перенастраивает уже созданный интерфейс — выполните переподключение.", color = Muted, style = MaterialTheme.typography.bodySmall)
    }
}

@Composable
fun SettingsHub(
    modifier: Modifier,
    onOpenProfiles: () -> Unit,
    onOpenPing: () -> Unit,
    onOpenRouting: () -> Unit,
    onOpenDiagnostics: () -> Unit,
    onOpenUpdates: () -> Unit,
    onBack: () -> Unit
) {
    val context = LocalContext.current
    val pingPrefs = remember(context) {
        context.getSharedPreferences("vento_server_ping", Context.MODE_PRIVATE)
    }
    var autoPingEnabled by remember {
        mutableStateOf(pingPrefs.getBoolean("auto_ping_enabled", true))
    }
    val connectionPrefs = remember(context) {
        context.getSharedPreferences("vento_connection_settings", Context.MODE_PRIVATE)
    }
    var muxEnabled by remember { mutableStateOf(connectionPrefs.getBoolean("mux_enabled", false)) }
    var tlsRecordFragmentEnabled by remember {
        mutableStateOf(connectionPrefs.getBoolean("tls_record_fragment_enabled", false))
    }
    var tunMtu by remember { mutableStateOf(connectionPrefs.getInt("tun_mtu", 1500).coerceIn(576, 9000)) }
    var quicProcessing by remember {
        mutableStateOf(connectionPrefs.getString("quic_processing", "allow") ?: "allow")
    }
    var dnsIpStrategy by remember {
        mutableStateOf(connectionPrefs.getString("dns_ip_strategy", "prefer_ipv4") ?: "prefer_ipv4")
    }
    var showDnsIpChoices by remember { mutableStateOf(false) }
    var selectedSettingsTab by rememberSaveable { mutableStateOf("home") }
    var selectedConnectionSection by rememberSaveable { mutableStateOf("general") }

    val homeLayoutPrefs = remember(context) { context.getSharedPreferences("vento_home_layout", Context.MODE_PRIVATE) }
    var separateSubscriptionScroll by remember { mutableStateOf(homeLayoutPrefs.getBoolean("separate_subscription_scroll", false)) }
    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 18.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        item {
            Row(verticalAlignment = Alignment.CenterVertically) {
                IconButton(onClick = {
                    if (selectedSettingsTab == "home") onBack()
                    else {
                        selectedSettingsTab = "home"
                        selectedConnectionSection = "menu"
                    }
                }) {
                    Icon(Icons.Default.ArrowBack, contentDescription = "Назад", tint = Color(0xFFE7E4F5))
                }
                Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text(
                        when (selectedSettingsTab) {
                            "main" -> "Основные"
                            "connection" -> "Подключение"
                            "ping" -> "Настройки Ping"
                            "routing" -> "Маршруты"
                            "advanced" -> "Дополнительно"
                            else -> "Настройки"
                        },
                        style = MaterialTheme.typography.headlineMedium,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        if (selectedSettingsTab == "home") "Центр управления Vento" else "Настройки раздела",
                        color = Muted,
                        style = MaterialTheme.typography.bodyMedium
                    )
                }
            }
        }
        item {
            if (selectedSettingsTab == "home") {
                SettingsGroup(title = "РАЗДЕЛЫ НАСТРОЕК") {
                    SettingsActionRow(
                        icon = Icons.Default.Tune,
                        title = "Основные",
                        detail = "Поведение и оформление главного экрана",
                        onClick = { selectedSettingsTab = "main" },
                        iconTint = Color(0xFF8A65FF)
                    )
                    SettingsActionRow(
                        icon = Icons.Default.Settings,
                        title = "Подключение",
                        detail = "Настройки VPN-соединения и протоколов",
                        onClick = {
                            selectedSettingsTab = "connection"
                            selectedConnectionSection = "menu"
                        },
                        iconTint = Color(0xFF8060FF)
                    )
                    SettingsActionRow(
                        icon = Icons.Default.Speed,
                        title = "Параметры Ping",
                        detail = "TCP-сканирование, HTTP-проверка VPN и авто-выбор",
                        onClick = { selectedSettingsTab = "ping" },
                        iconTint = Color(0xFF43D982)
                    )
                    SettingsActionRow(
                        icon = Icons.Default.Route,
                        title = "Маршруты",
                        detail = "Роутинг и правила доступа",
                        onClick = { selectedSettingsTab = "routing" },
                        iconTint = Color(0xFF25B8C9)
                    )
                    SettingsActionRow(
                        icon = Icons.Default.Tune,
                        title = "Дополнительно",
                        detail = "Расширенные настройки",
                        onClick = { selectedSettingsTab = "advanced" },
                        iconTint = Color(0xFF63D985)
                    )
                }
            }
        }
        item {
            if (selectedSettingsTab == "connection") {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                if (selectedConnectionSection == "menu") {
                    SettingsGroup(title = "ПАРАМЕТРЫ ПОДКЛЮЧЕНИЯ") {
                        SettingsActionRow(
                            icon = Icons.Default.Settings,
                            title = "Общие",
                            detail = "Сведения о VPN-интерфейсе и ядре",
                            onClick = { selectedConnectionSection = "general" },
                            iconTint = Color(0xFF8060FF)
                        )
                        SettingsActionRow(
                            icon = Icons.Default.Memory,
                            title = "TUN",
                            detail = "Виртуальный интерфейс и размер MTU",
                            onClick = { selectedConnectionSection = "tun" },
                            iconTint = Color(0xFF43D982)
                        )
                        SettingsActionRow(
                            icon = Icons.Default.Hub,
                            title = "MUX и TLS",
                            detail = "Мультиплексирование и фрагментация TLS",
                            onClick = { selectedConnectionSection = "mux" },
                            iconTint = Color(0xFFFFB52E)
                        )
                        SettingsActionRow(
                            icon = Icons.Default.Language,
                            title = "Сеть и DNS",
                            detail = "QUIC, IPv4 и IPv6",
                            onClick = { selectedConnectionSection = "network" },
                            iconTint = Color(0xFF25B8C9)
                        )
                    }
                }
                if (selectedConnectionSection != "menu") {
                    SettingsActionRow(
                        icon = Icons.Default.ArrowBack,
                        title = "Все параметры подключения",
                        detail = "Вернуться к списку подразделов",
                        onClick = { selectedConnectionSection = "menu" },
                        iconTint = when (selectedConnectionSection) {
                            "tun" -> Color(0xFF43D982)
                            "mux" -> Color(0xFFFFB52E)
                            "network" -> Color(0xFF25B8C9)
                            else -> Color(0xFF8060FF)
                        }
                    )
                }
                if (selectedConnectionSection == "general") {
                    SettingsGroup(title = "ОБЩИЕ ПАРАМЕТРЫ") {
                        SettingRow("VPN-интерфейс", "Android VPNService · TUN")
                        SettingRow("Ядро", "sing-box-lx 1.14.7-lx.48")
                        SettingRow("Протоколы", "Параметры применяются только к совместимым профилям")
                    }
                }
                if (selectedConnectionSection == "tun") {
                    SettingsGroup(title = "TUN И MTU") {
                        Text("TUN — системный VPN-интерфейс Android. Он активен во время VPN-подключения и не отключается отдельно.", color = Muted, style = MaterialTheme.typography.bodySmall)
                        Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Text("TUN MTU", fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f))
                                Text(tunMtu.toString(), color = Muted, fontWeight = FontWeight.Medium)
                            }
                            androidx.compose.material3.Slider(
                                value = tunMtu.toFloat(),
                                onValueChange = { value -> tunMtu = value.toInt() },
                                onValueChangeFinished = {
                                    connectionPrefs.edit().putInt("tun_mtu", tunMtu).apply()
                                },
                                valueRange = 576f..9000f
                            )
                            Text("Размер пакета виртуального интерфейса. Диапазон 576–9000. Применяется при следующем подключении к протоколам, кроме VLESS и WireGuard.", color = Muted, style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
                if (selectedConnectionSection == "mux") {
                    SettingsGroup(title = "MUX И TLS") {
                        SettingsSwitchRow(
                            icon = Icons.Default.Hub,
                            iconTint = Color(0xFFFFB52E),
                            title = "MUX · мультиплексирование",
                            detail = "Для VMess, Trojan и Shadowsocks. Может помочь при большом числе коротких соединений, но иногда снижает скорость.",
                            checked = muxEnabled,
                            onCheckedChange = { enabled ->
                                muxEnabled = enabled
                                connectionPrefs.edit().putBoolean("mux_enabled", enabled).apply()
                            }
                        )
                        HorizontalDivider(color = Color(0xFF2A3953))
                        SettingsSwitchRow(
                            icon = Icons.Default.Shield,
                            iconTint = Color(0xFF8A65FF),
                            title = "TLS Record Fragmentation",
                            detail = "Разделение TLS handshake на записи. Применяется к TLS-профилям, кроме VLESS; может увеличить задержку.",
                            checked = tlsRecordFragmentEnabled,
                            onCheckedChange = { enabled ->
                                tlsRecordFragmentEnabled = enabled
                                connectionPrefs.edit().putBoolean("tls_record_fragment_enabled", enabled).apply()
                            }
                        )
                        Text("Настройки MUX фиксированы на h2mux (4 соединения / 4 потока). Отдельные режимы доступны не для всех протоколов.", color = Muted, style = MaterialTheme.typography.bodySmall)
                    }
                }
                if (selectedConnectionSection == "network") {
                    SettingsGroup(title = "СЕТЬ И DNS") {
                        SettingsSwitchRow(
                            icon = Icons.Default.Language,
                            iconTint = Color(0xFF25B8C9),
                            title = "Блокировать QUIC (UDP/443)",
                            detail = "Отключает HTTP/3 через UDP. При включении браузер обычно переключается на TCP/HTTPS.",
                            checked = quicProcessing == "reject",
                            onCheckedChange = { enabled ->
                                quicProcessing = if (enabled) "reject" else "allow"
                                connectionPrefs.edit().putString("quic_processing", quicProcessing).apply()
                            }
                        )
                        HorizontalDivider(color = Color(0xFF2A3953))
                        Row(
                            modifier = Modifier.fillMaxWidth()
                                .clip(RoundedCornerShape(12.dp))
                                .clickable { showDnsIpChoices = true }
                                .padding(horizontal = 4.dp, vertical = 9.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(11.dp)
                        ) {
                            Box(
                                Modifier.size(40.dp).background(Color(0xFF25B8C9).copy(alpha = 0.13f), RoundedCornerShape(12.dp)),
                                contentAlignment = Alignment.Center
                            ) {
                                Icon(Icons.Default.Dns, contentDescription = null, tint = Color(0xFF25B8C9), modifier = Modifier.size(21.dp))
                            }
                            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                                Text("Предпочтительный IP", fontWeight = FontWeight.SemiBold)
                                Text("Выбор адресов DNS для совместимых протоколов", color = Muted, style = MaterialTheme.typography.bodySmall)
                            }
                            Text(
                                when (dnsIpStrategy) {
                                    "prefer_ipv6" -> "IPv6"
                                    "ipv4_only" -> "Только IPv4"
                                    "ipv6_only" -> "Только IPv6"
                                    else -> "IPv4"
                                },
                                color = Accent
                            )
                            Icon(Icons.Default.ChevronRight, contentDescription = null, tint = Muted)
                        }
                        if (showDnsIpChoices) {
                            AlertDialog(
                                onDismissRequest = { showDnsIpChoices = false },
                                title = { Text("Предпочтительный IP") },
                                text = {
                                    Column {
                                        listOf(
                                            "prefer_ipv4" to "IPv4 предпочтительно",
                                            "prefer_ipv6" to "IPv6 предпочтительно",
                                            "ipv4_only" to "Только IPv4",
                                            "ipv6_only" to "Только IPv6"
                                        ).forEach { (value, label) ->
                                            val selected = dnsIpStrategy == value
                                            Row(
                                                modifier = Modifier
                                                    .fillMaxWidth()
                                                    .clip(RoundedCornerShape(12.dp))
                                                    .background(if (selected) Color(0xFF25284A) else Color.Transparent)
                                                    .clickable {
                                                        dnsIpStrategy = value
                                                        connectionPrefs.edit().putString("dns_ip_strategy", value).apply()
                                                        showDnsIpChoices = false
                                                    }
                                                    .padding(horizontal = 10.dp, vertical = 7.dp),
                                                verticalAlignment = Alignment.CenterVertically
                                            ) {
                                                RadioButton(
                                                    selected = selected,
                                                    onClick = {
                                                        dnsIpStrategy = value
                                                        connectionPrefs.edit().putString("dns_ip_strategy", value).apply()
                                                        showDnsIpChoices = false
                                                    },
                                                    colors = RadioButtonDefaults.colors(
                                                        selectedColor = Accent,
                                                        unselectedColor = Muted
                                                    )
                                                )
                                                Spacer(Modifier.width(8.dp))
                                                Text(
                                                    label,
                                                    color = if (selected) Accent else Color.White,
                                                    fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal
                                                )
                                            }
                                        }
                                    }
                                },
                                confirmButton = {
                                    TextButton(onClick = { showDnsIpChoices = false }) { Text("Закрыть") }
                                }
                            )
                        }
                    }
                }
                Text("Изменения применяются при следующем подключении. VLESS и WireGuard не затрагиваются этими настройками.", color = Muted, style = MaterialTheme.typography.bodySmall)
            }
            }
        }
        item {
            if (selectedSettingsTab == "ping") {
            val pingModes = listOf(
                Triple("proxy_get", "HTTP GET через прокси", "Проверяет загрузку ответа через текущий активный VPN."),
                Triple("proxy_head", "HTTP HEAD через прокси", "Проверяет HTTP-заголовки через текущий активный VPN."),
                Triple("tcp", "TCP-проверка", "Быстрый предварительный замер TCP-порта каждого сервера.")
            )
            var selectedPingMode by remember {
                mutableStateOf(
                    (pingPrefs.getString("ping_method", "tcp") ?: "tcp")
                        .takeIf { it in setOf("proxy_get", "proxy_head", "tcp") } ?: "tcp"
                )
            }
            LaunchedEffect(selectedPingMode) {
                pingPrefs.edit().putString("ping_method", selectedPingMode).apply()
            }
            SettingsGroup(title = "ПРОВЕРКА АКТИВНОГО VPN") {
                Text(
                    "TCP показывает доступность порта. Ручная проверка в главном списке дополнительно проверяет UDP-серверы через URLTest при отключённом VPN. GET/HEAD проверяет активный VPN; полный прокси-пинг доступен в разделе Ping.",
                    color = Muted,
                    style = MaterialTheme.typography.bodySmall
                )
                pingModes.forEach { (key, label, detail) ->
                    val selected = selectedPingMode == key
                    Row(
                        modifier = Modifier.fillMaxWidth()
                            .clip(RoundedCornerShape(13.dp))
                            .background(if (selected) Color(0xFF25284A) else Color(0xFF182541))
                            .clickable {
                                selectedPingMode = key
                                pingPrefs.edit().putString("ping_method", key).apply()
                            }
                            .padding(horizontal = 11.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                            Text(label, fontWeight = FontWeight.SemiBold, color = if (selected) Color.White else Color(0xFFE0E6F2))
                            Text(detail, color = Muted, style = MaterialTheme.typography.bodySmall)
                        }
                        RadioButton(
                            selected = selected,
                            onClick = {
                                selectedPingMode = key
                                pingPrefs.edit().putString("ping_method", key).apply()
                            }
                        )
                    }
                }
            }
            SettingsGroup(title = "АВТОМАТИЗАЦИЯ") {
                    SettingsSwitchRow(
                        icon = Icons.Default.Speed,
                        iconTint = Color(0xFF43D982),
                        title = "Автопроверка пинга",
                        detail = "Фоновая проверка до 12 серверов каждые 15 минут. Ручная проверка остаётся доступной.",
                        checked = autoPingEnabled,
                        onCheckedChange = { enabled ->
                            autoPingEnabled = enabled
                            pingPrefs.edit().putBoolean("auto_ping_enabled", enabled).apply()
                        }
                    )
                    SettingsActionRow(
                        icon = Icons.Default.Speed,
                        title = "Запустить проверку Ping",
                        detail = "Задержка, HTTPS и доступность прокси",
                        onClick = onOpenPing,
                        iconTint = Color(0xFF43D982)
                    )
                }
            }
        }
        item {
            if (selectedSettingsTab == "main") {
                SettingsGroup(title = "ГЛАВНЫЙ ЭКРАН") {
                    SettingsSwitchRow(
                        icon = Icons.Default.Tune,
                        iconTint = Color(0xFF8A65FF),
                        title = if (separateSubscriptionScroll) "Раздельная прокрутка" else "Совместная прокрутка",
                        detail = if (separateSubscriptionScroll) "Блок подписок и список серверов внутри открытой подписки прокручиваются независимо." else "Подписки и серверы входят в общую прокрутку главной страницы.",
                        checked = separateSubscriptionScroll,
                        onCheckedChange = { enabled ->
                            separateSubscriptionScroll = enabled
                            homeLayoutPrefs.edit().putBoolean("separate_subscription_scroll", enabled).apply()
                        }
                    )
                }
            }
        }
        item {
            if (selectedSettingsTab == "home") {
                SettingsGroup(title = "ПРОФИЛИ И ПОДПИСКИ") {
                    SettingsActionRow(
                        icon = Icons.Default.Folder,
                        title = "Профили и подписки",
                        detail = "Импорт, обновление и управление серверами",
                        onClick = onOpenProfiles
                    )
                }
            }
        }
        item {
            if (selectedSettingsTab == "routing") {
                SettingsGroup(title = "МАРШРУТИЗАЦИЯ") {
                    SettingsActionRow(
                        icon = Icons.Default.Route,
                        title = "Маршрутизация приложений",
                        detail = "Выбор приложений, белый и чёрный списки",
                        onClick = onOpenRouting,
                        iconTint = Color(0xFF25B8C9)
                    )
                    Text(
                        "Правила применяются при создании VPN-туннеля. После изменения списка приложений переподключите VPN.",
                        color = Muted,
                        style = MaterialTheme.typography.bodySmall
                    )
                }
            }
        }
        item {
            if (selectedSettingsTab == "advanced") {
                SettingsGroup(title = "ДОПОЛНИТЕЛЬНО") {
                    SettingsActionRow(
                        icon = Icons.Default.SystemUpdate,
                        title = "Обновление приложения",
                        detail = "Проверить новую версию Vento",
                        onClick = onOpenUpdates,
                        iconTint = Color(0xFF43D982)
                    )
                    SettingsActionRow(
                        icon = Icons.Default.BugReport,
                        title = "Диагностика и журналы",
                        detail = "Журнал запуска и ошибок VPN",
                        onClick = onOpenDiagnostics,
                        iconTint = Color(0xFF8A65FF)
                    )
                }
            }
        }
    }
}

@Composable
private fun SettingsGroup(title: String, content: @Composable ColumnScope.() -> Unit) {
    PanelCard {
        Text(title, color = Accent, style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.Bold, letterSpacing = 1.sp)
        Column(verticalArrangement = Arrangement.spacedBy(7.dp), content = content)
    }
}

@Composable
private fun SettingsActionRow(
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    title: String,
    detail: String,
    onClick: () -> Unit,
    iconTint: Color = Accent
) {
    Card(
        onClick = onClick,
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(18.dp),
        colors = CardDefaults.cardColors(containerColor = Color(0xFF1A2942))
    ) {
        Row(
            modifier = Modifier.fillMaxWidth().heightIn(min = 70.dp).padding(horizontal = 13.dp, vertical = 11.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Box(
                Modifier.size(44.dp).background(iconTint.copy(alpha = 0.13f), RoundedCornerShape(13.dp)),
                contentAlignment = Alignment.Center
            ) {
                Icon(icon, contentDescription = null, tint = iconTint, modifier = Modifier.size(23.dp))
            }
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                Text(title, fontWeight = FontWeight.SemiBold, style = MaterialTheme.typography.bodyLarge)
                Text(detail, color = Muted, style = MaterialTheme.typography.bodySmall, maxLines = 2)
            }
            Icon(Icons.Default.ChevronRight, contentDescription = null, tint = Muted)
        }
    }
}

@Composable
private fun SettingsSwitchRow(
    title: String,
    detail: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    icon: androidx.compose.ui.graphics.vector.ImageVector = Icons.Default.Tune,
    iconTint: Color = Accent
) {
    Row(
        modifier = Modifier.fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .clickable { onCheckedChange(!checked) }
            .padding(horizontal = 4.dp, vertical = 9.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(11.dp)
    ) {
        Box(
            Modifier.size(40.dp).background(iconTint.copy(alpha = 0.13f), RoundedCornerShape(12.dp)),
            contentAlignment = Alignment.Center
        ) {
            Icon(icon, contentDescription = null, tint = iconTint, modifier = Modifier.size(21.dp))
        }
        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
            Text(title, fontWeight = FontWeight.SemiBold)
            Text(detail, color = Muted, style = MaterialTheme.typography.bodySmall)
        }
        Switch(checked = checked, onCheckedChange = null)
    }
}

@Composable
private fun SettingRow(title: String, detail: String) {
    Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
        Text(title, fontWeight = FontWeight.SemiBold)
        Text(detail, color = Muted, style = MaterialTheme.typography.bodySmall)
    }
}

@Composable
private fun QuickCard(title: String, detail: String, icon: androidx.compose.ui.graphics.vector.ImageVector, onClick: () -> Unit, modifier: Modifier = Modifier) {
    Card(
        onClick = onClick,
        modifier = modifier,
        shape = RoundedCornerShape(18.dp),
        colors = CardDefaults.cardColors(containerColor = Panel)
    ) {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(7.dp)) {
            Icon(icon, null, tint = Accent)
            Text(title, fontWeight = FontWeight.SemiBold)
            Text(detail, color = Muted, style = MaterialTheme.typography.bodySmall)
        }
    }
}


@Composable
fun DiagnosticsHub(modifier: Modifier) {
    val context = LocalContext.current
    val store = remember { DiagnosticsStore(context) }
    var detailedNativeLogs by remember { mutableStateOf(store.detailedNativeLogs()) }
    val clipboard = LocalClipboardManager.current
    val scope = rememberCoroutineScope()
    var log by remember { mutableStateOf("") }
    var logLoading by remember { mutableStateOf(true) }
    LaunchedEffect(store) {
        log = withContext(Dispatchers.IO) { store.read() }
        logLoading = false
    }
    val saveTxt = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("text/plain")
    ) { uri ->
        if (uri == null) {
            Toast.makeText(context, "Сохранение отменено", Toast.LENGTH_SHORT).show()
        } else {
            scope.launch {
                withContext(Dispatchers.IO) {
                    runCatching {
                        val snapshot = store.read()
                        context.contentResolver.openOutputStream(uri)?.bufferedWriter(Charsets.UTF_8)?.use {
                            it.write(snapshot)
                        } ?: error("Не удалось открыть TXT-файл")
                    }
                }.onSuccess {
                    Toast.makeText(context, "Журнал сохранён в TXT", Toast.LENGTH_LONG).show()
                }.onFailure { error ->
                    Toast.makeText(context, "Ошибка сохранения: ${error.localizedMessage ?: "неизвестно"}", Toast.LENGTH_LONG).show()
                }
            }
        }
    }

    ScreenColumn(modifier) {
        val buildLabel = if (BuildConfig.CI_RUN_NUMBER > 0) "сборка №${BuildConfig.CI_RUN_NUMBER}" else "локальная сборка"
        Header("Диагностика", "Vento ${BuildConfig.VERSION_NAME} · ${BuildConfig.BUILD_TYPE} · $buildLabel")
        PanelCard {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text("Подробный журнал ядра", fontWeight = FontWeight.SemiBold)
                    Text("Обычно только предупреждения и ошибки. Изменение при переподключении.",
                        color = Muted, style = MaterialTheme.typography.labelSmall)
                }
                Switch(checked = detailedNativeLogs, onCheckedChange = { enabled ->
                    detailedNativeLogs = enabled
                    store.setDetailedNativeLogs(enabled)
                })
            }
            OutlinedButton(onClick = {
                val activity = context.findActivity()
                if (activity != null && UiFrameSampler.start(activity)) {
                    Toast.makeText(context, "15 секунд: вернитесь на главный экран и полистайте меню.", Toast.LENGTH_LONG).show()
                } else {
                    Toast.makeText(context, "Замер уже идёт или недоступен", Toast.LENGTH_SHORT).show()
                }
            }, modifier = Modifier.fillMaxWidth()) {
                Icon(Icons.Default.Speed, null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(6.dp))
                Text("Замер плавности · 15 с")
            }
        }
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            OutlinedButton(onClick = {
                logLoading = true
                scope.launch {
                    log = withContext(Dispatchers.IO) { store.read() }
                    logLoading = false
                }
            }, enabled = !logLoading) {
                Icon(Icons.Default.Refresh, null)
                Spacer(Modifier.width(6.dp))
                Text("Обновить")
            }
            OutlinedButton(
                onClick = {
                    scope.launch {
                        log = withContext(Dispatchers.IO) { store.read() }
                        if (log.isNotBlank()) clipboard.setText(AnnotatedString(log))
                    }
                },
                enabled = !logLoading
            ) {
                Icon(Icons.Default.ContentCopy, null)
                Spacer(Modifier.width(6.dp))
                Text("Копировать")
            }
            OutlinedButton(
                onClick = { if (log.isNotBlank()) saveTxt.launch("vento-diagnostics.txt") },
                enabled = log.isNotBlank()
            ) {
                Icon(Icons.Default.SaveAlt, null)
                Spacer(Modifier.width(6.dp))
                Text("TXT")
            }
        }
        PanelCard {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text("Журнал событий", fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f))
                Text("${log.lineSequence().count { it.isNotBlank() }} строк", color = Muted, style = MaterialTheme.typography.labelSmall)
                TextButton(onClick = {
                    logLoading = true
                    scope.launch {
                        withContext(Dispatchers.IO) { store.clear() }
                        log = ""
                        logLoading = false
                    }
                }, enabled = !logLoading) {
                    Icon(Icons.Default.Delete, null)
                    Text("Очистить")
                }
            }
            if (logLoading) {
                Text("Загрузка журнала…", color = Muted)
            } else if (log.isBlank()) {
                Text("Записей пока нет. Нажмите «Обновить» после попытки подключения VPN.", color = Muted)
            } else {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 180.dp, max = 480.dp)
                        .verticalScroll(rememberScrollState())
                        .background(Color(0xFF0B1424), RoundedCornerShape(12.dp))
                        .padding(12.dp)
                ) {
                    Text(
                        log,
                        color = Color(0xFFD8E1F2),
                        style = MaterialTheme.typography.bodySmall
                    )
                }
            }
        }
        Text(
            "«Копировать» помещает журнал в буфер обмена. «TXT» сохраняет его в выбранное место как обычный текстовый файл. UUID и секретные ключи скрываются автоматически.",
            color = Muted,
            style = MaterialTheme.typography.bodySmall
        )
    }
}

internal fun formatTrafficBytes(bytes: Long): String = when {
    bytes >= 1024L * 1024L * 1024L -> String.format(java.util.Locale.US, "%.2f GB", bytes / (1024.0 * 1024.0 * 1024.0))
    bytes >= 1024L * 1024L -> String.format(java.util.Locale.US, "%.1f MB", bytes / (1024.0 * 1024.0))
    bytes >= 1024L -> String.format(java.util.Locale.US, "%.1f KB", bytes / 1024.0)
    else -> "$bytes B"
}


private fun pingLatencyMs(value: String?): Long? =
    value?.substringBefore(" ")?.toLongOrNull()

private fun pingIndicatorColor(value: String?): Color {
    if (value.isNullOrBlank()) return Color(0xFF718096)
    if (value.startsWith("Ошибка", ignoreCase = true)) return Color(0xFFEF5350)
    val latency = pingLatencyMs(value) ?: return Color(0xFF718096)
    return when {
        latency <= 100L -> Color(0xFF35D07F)
        latency <= 200L -> Color(0xFFFFC247)
        latency <= 500L -> Color(0xFFFF963B)
        else -> Color(0xFFEF5350)
    }
}

