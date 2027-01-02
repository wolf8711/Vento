package com.vento.vpn.ui

import androidx.compose.ui.graphics.drawscope.withTransform
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.tween
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.contentDescription
import com.vento.vpn.core.profile.isSectionMarker
import com.vento.vpn.platform.AutoConnectMode
import com.vento.vpn.platform.isUdpAutoProtocol
import com.vento.vpn.platform.VentoVpnService
import com.vento.vpn.platform.TransitionProtection
import com.vento.vpn.platform.VentoProbeSession
import com.vento.vpn.platform.AndroidDefaultNetworkMonitor
import com.vento.vpn.platform.DirectPingBatch
import com.vento.vpn.platform.DirectPingTarget
import com.vento.vpn.platform.directPingEndpoints
import com.vento.vpn.platform.automaticDirectPingAllowed
import com.vento.vpn.platform.directBackgroundStateAllowed
import com.vento.vpn.platform.watchAutomaticDirectPing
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
import androidx.compose.ui.focus.focusRequester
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
import com.vento.vpn.core.profile.isUnavailable
import com.vento.vpn.core.profile.primaryMember
import com.vento.vpn.core.profile.isManualSelector
import com.vento.vpn.core.profile.ManualSelectorBinding
import com.vento.vpn.core.profile.ManualSelectorChoices
import com.vento.vpn.core.profile.selectableSubscriptionProfiles
import com.vento.vpn.core.profile.AutoCandidateScope
import com.vento.vpn.core.profile.openedHomeAutoScope
import com.vento.vpn.core.profile.providerGroupAutoScope
import com.vento.vpn.core.profile.PresentedSubscriptionGroup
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
import com.vento.vpn.platform.recordProviderInterval
import com.vento.vpn.platform.writeProviderMetadata
import androidx.activity.compose.BackHandler
import com.vento.vpn.core.profile.VlessSubscriptionClient
import com.vento.vpn.core.profile.VlessSubscriptionParser
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions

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
private fun VentoMark(palette: Int, modifier: Modifier) {
    val ribbons = remember {
        listOf(
            "M24,53 C34,47 42,50 50,61 C53,65 57,67 62,65 C58,70 54,75 50,77 C44,73 42,66 37,60 C33,55 29,53 24,53 Z",
            "M44,71 C51,76 56,60 65,51 C71,45 78,43 84,43 C73,49 69,60 62,70 C55,80 48,81 44,71 Z",
            "M50,56 C58,45 66,40 77,39 C65,43 61,49 56,56 L53,60 Z",
        ).map { androidx.compose.ui.graphics.vector.PathParser().parsePathString(it).toPath() }
    }
    val inks = remember(palette) {
        when (palette) {
            1 -> listOf(Color(0xFF298DF5), Color(0xFF83F5FF), Color(0xFF26CCFF))
            2 -> listOf(Color(0xFF26BE92), Color(0xFFADFFE0), Color(0xFF62E9B7))
            3 -> listOf(Color(0xFF9985FF), Color(0xFFFFB7DE), Color(0xFF79B7FF))
            else -> listOf(Color(0xFF25ABF0), Color(0xFF58F5D6), Color(0xFF23CCC8))
        }
    }
    Canvas(modifier) {
        val factor = minOf(size.width / 60f, size.height / 40f)
        withTransform({
            translate(size.width / 2f, size.height / 2f)
            scale(factor, factor, androidx.compose.ui.geometry.Offset.Zero)
            translate(-54f, -59f)
        }) {
            ribbons.forEachIndexed { index, path -> drawPath(path, inks[index]) }
        }
    }
}

@Composable
private fun Header(title: String, subtitle: String) {
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Text(title, style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
        Row(verticalAlignment = Alignment.CenterVertically) {
            if (subtitle.startsWith("Vento ")) {
                VentoMark(0, Modifier.size(22.dp, 16.dp))
                Spacer(Modifier.width(6.dp))
            }
            Text(subtitle, style = MaterialTheme.typography.bodyMedium, color = Muted)
        }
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


private val powerThemes = listOf(
    "1 · Мягкое свечение", "2 · Двойное кольцо", "3 · Щит",
    "4 · Встроенная кнопка", "5 · Авто и вручную", "6 · Нижний сектор",
    "7 · Океан", "8 · Изумруд", "9 · Северное сияние"
)

private const val WATER_STYLE = "power_water_style"
private val waterNames = listOf("Спокойная волна", "Двойная волна", "Вода с пузырьками", "Неоновая волна")
private fun android.content.SharedPreferences.waterStyle() =
    getInt(WATER_STYLE, 3).takeIf { it in 1..waterNames.size } ?: 3

@Composable
private fun WaterStylePicker(prefs: android.content.SharedPreferences) {
    var style by remember { mutableStateOf(prefs.waterStyle()) }
    var open by remember { mutableStateOf(false) }
    var replay by remember { mutableStateOf(0) }
    Box {
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f).clickable { open = true }.padding(vertical = 8.dp)) {
                Text("Эффект воды", fontWeight = FontWeight.SemiBold)
                Text(waterNames[style - 1], color = Muted, style = MaterialTheme.typography.bodySmall)
            }
            IconButton(onClick = { open = true }) { Icon(Icons.Default.ArrowDropDown, "Выбрать эффект") }
            Box(Modifier.size(56.dp).clip(CircleShape).background(Color(0xFF091224))
                .border(1.dp, Color(0xFF76F1BE), CircleShape).clickable { replay++ },
                contentAlignment = Alignment.Center) {
                WaterLayer(style, false, false, false, replay)
                Icon(Icons.Default.PlayArrow, "Повторить анимацию", tint = Color.White)
            }
        }
        DropdownMenu(expanded = open, onDismissRequest = { open = false }, containerColor = Panel) {
            waterNames.forEachIndexed { index, name ->
                DropdownMenuItem(text = { Text(name) }, trailingIcon = {
                    if (style == index + 1) Icon(Icons.Default.Check, null, tint = Accent)
                }, onClick = {
                    style = index + 1
                    prefs.edit().putInt(WATER_STYLE, style).apply()
                    open = false
                    replay++
                })
            }
        }
    }
}

@Composable
private fun WaterLayer(style: Int, connected: Boolean, connecting: Boolean, stopping: Boolean, preview: Int? = null, palette: Int = 0) {
    // Only the canvas reads animation state. A settled connection needs no frame loop.
    val level = remember { Animatable(if (connected && !connecting) if (palette > 0) 0.62f else 0.91f else 0f) }
    val phase = remember { Animatable(0f) }
    LaunchedEffect(connected, connecting, stopping, preview, style, palette) {
        if (preview != null) {
            level.snapTo(0f)
            level.animateTo(0.9f, tween(2100))
            delay(300)
            level.animateTo(0.52f, tween(700))
        } else {
            val target = when {
                stopping -> 0f
                connecting -> if (palette > 0) 0.48f else 0.67f
                connected -> if (palette > 0) 0.62f else 0.91f
                else -> 0f
            }
            level.animateTo(target, tween(if (connecting && !stopping) 2200 else 520))
        }
    }
    LaunchedEffect(connecting, stopping, connected, preview, style, palette) {
        if (preview != null || (connecting && !stopping)) {
            do {
                phase.snapTo(0f)
                phase.animateTo(6.2831855f, tween(3100, easing = LinearEasing))
                delay(16)
            } while (preview == null)
        } else if (phase.value > 0f) {
            phase.animateTo(6.2831855f, tween(700))
            phase.snapTo(0f)
        }
    }
    val curve = remember { androidx.compose.ui.graphics.Path() }
    val fill = remember(style, palette) {
        when (palette) {
            1 -> Brush.verticalGradient(listOf(Color(0xFF00AFFF), Color(0xFF005895), Color(0xFF022341)))
            2 -> Brush.verticalGradient(listOf(Color(0xFF79F2C2), Color(0xFF176452), Color(0xFF082A29)))
            3 -> Brush.linearGradient(listOf(Color(0xFFCC6EFF), Color(0xFF5232A7), Color(0xFF234CB5), Color(0xFF201842)))
            else ->
        Brush.verticalGradient(listOf(
            if (style == 3) Color(0xFF04899B) else Color(0xFF039D66),
            if (style == 3) Color(0xFF02505F) else Color(0xFF046046), Color(0xFF042326)))
        }
    }
    Canvas(Modifier.fillMaxSize()) {
        val depth = level.value
        if (depth <= 0f) return@Canvas
        val w = size.width
        val h = size.height
        val p = phase.value
        val y = h * (1f - depth)
        val amplitude = h * minOf(depth, 0.12f) * when (style) {
            1 -> 0.24f
            2 -> 0.48f
            3 -> 0.38f
            else -> 0.65f
        }
        fun trace(offset: Float, scale: Float) {
            curve.reset()
            for (i in 0..64) {
                val u = i / 64f
                val wave = kotlin.math.sin(u * 6.2831855f + offset) +
                    (if (style == 3) 0.16f * kotlin.math.sin(u * 19f - offset * 2f) else 0f)
                val height = y + amplitude * scale * wave
                if (i == 0) curve.moveTo(0f, height) else curve.lineTo(w * u, height)
            }
        }
        fun closeWater() {
            curve.lineTo(w, h)
            curve.lineTo(0f, h)
            curve.close()
        }
        if (style == 2) {
            trace(-p + 1.2f, -1.15f)
            closeWater()
            drawPath(curve, if (palette == 2) Color(0xBB67E9B2) else Color(0xB511C9CD))
        }
        trace(p + if (style == 4) 3.14f else -0.75f, 1f)
        closeWater()
        drawPath(curve, fill, alpha = if (style == 2) 0.78f else 0.95f)
        trace(p + if (style == 4) 3.14f else -0.75f, 1f)
        if (style == 4) {
            for (width in listOf(16f, 9f, 5f)) {
                drawPath(curve, if (palette == 3) Color(0x609579FF) else Color(0x4000FF93), style = Stroke(width.dp.toPx()))
            }
        }
        drawPath(curve, if (palette == 3) Color(0xFFFFC1EF) else if (style == 3) Color(0xFFAFF7FF) else Color(0xFF82FFBB),
            style = Stroke((if (style >= 3) 2.dp else 1.dp).toPx()))
        if (style == 3) {
            repeat(11) { i ->
                val t = (i * 0.371f + p / 6.2831855f) % 1f
                val radius = w * (0.008f + (i % 4) * 0.004f)
                val x = w * (0.12f + (i * 0.237f % 0.76f) + 0.018f * kotlin.math.sin(p + i))
                val centerY = h - t * h * depth
                if (centerY - radius > y + amplitude * 1.2f) {
                    val center = androidx.compose.ui.geometry.Offset(x, centerY)
                    drawCircle(Color(0x7774F8FF), radius, center, style = Stroke(w * 0.0025f))
                    drawCircle(Color(0xBAEFFFFF), radius * 0.28f,
                        center - androidx.compose.ui.geometry.Offset(radius * 0.35f, radius * 0.38f))
                }
            }
        }
    }
}

@Composable
private fun WaterSector(palette: Int) {
    Canvas(Modifier.fillMaxSize()) {
        val w = size.width
        val h = size.height
        val path = androidx.compose.ui.graphics.Path().apply {
            moveTo(0f, h * 0.18f)
            cubicTo(w * 0.36f, -h * 0.17f, w * 0.6f, h * 0.36f, w, h * 0.05f)
        }
        drawPath(path, lookTint(palette), style = Stroke(1.dp.toPx()))
        path.lineTo(w, h)
        path.lineTo(0f, h)
        path.close()
        drawPath(path, if (palette > 0) lookBase(palette).copy(alpha = .88f) else Color(0xAB06191F))
    }
}

@Composable
private fun EnergyPowerButton(
    waterStyle: Int,
    theme: Int, connected: Boolean, connecting: Boolean, stopping: Boolean,
    elapsed: () -> Long, onClick: () -> Unit, auto: @Composable () -> Unit,
    verified: Boolean = connected
) {
    val palette = (theme - 6).coerceIn(0, 3)
    val ring = when {
        stopping || connecting || (connected && !verified) -> Color(0xFFFFC46B)
        palette > 0 -> lookTint(palette).copy(alpha = if (connected) 1f else .62f)
        connected -> Color(0xFF72F7AF)
        else -> Color(0xFFAFA1FF)
    }
    val top = when {
        connected && !verified -> Color(0xFF5C3C14)
        palette > 0 -> lookBase(palette)
        theme == 2 -> Color(0xFF0C1120)
        theme == 3 -> Color(0xFF302B56)
        !connected -> Color(0xFF29254B)
        theme == 1 -> Color(0xFF167266)
        else -> Color(0xFF105C3C)
    }
    val fill = remember(top, connected, verified, theme) {
        Brush.verticalGradient(listOf(top, if (connected && !verified) Color(0xFF1F1408) else if (palette > 0) Color(0xFF070C19) else if (connected && theme !in 2..3) Color(0xFF041D17) else Color(0xFF090D19)))
    }
    val inside = theme !in 2..3
    Box(Modifier.widthIn(max = 244.dp).fillMaxWidth().aspectRatio(1f)
        .clip(CircleShape).background(fill).border(2.dp, ring, CircleShape)) {
        if (theme >= 6) WaterLayer(when (theme) { 7 -> 3; 8 -> 2; 9 -> 4; else -> waterStyle },
            connected, connecting, stopping, palette = palette)
        if (theme == 2) Box(Modifier.matchParentSize().padding(6.dp).border(1.dp, ring, CircleShape))
        Column(Modifier.fillMaxWidth().fillMaxHeight(if (inside) 0.69f else 1f)
            .clickable(enabled = !stopping, onClick = onClick),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.Center) {
            Box(contentAlignment = Alignment.Center) {
                if (theme == 3) Icon(Icons.Default.Shield, null, Modifier.size(74.dp), tint = ring)
                Icon(Icons.Default.PowerSettingsNew,
                    when { stopping -> "Отключение VPN"; connecting -> "Отменить подключение"
                        connected -> "Отключить VPN"; else -> "Подключить VPN" },
                    Modifier.size(if (theme == 3) 38.dp else 54.dp),
                    tint = if (theme == 3) top else if (palette > 0 && connected) Color.White else ring)
            }
            val seconds = if (connected) elapsed() else 0L
            val status = when {
                stopping -> "Отключение…"
                connecting -> "Отменить"
                connected -> "%02d:%02d:%02d".format(seconds / 3600, seconds / 60 % 60, seconds % 60)
                else -> "Подключить"
            }
            Text(status, color = Color.White, maxLines = 1, fontWeight = FontWeight.Bold,
                fontSize = if (connected && !stopping && !connecting) 28.sp else 17.sp)
            if (connected && verified && theme == 2) Icon(Icons.Default.Shield, null, Modifier.size(24.dp), tint = ring)
        }
        if (inside) Box(Modifier.align(Alignment.BottomCenter).fillMaxWidth().fillMaxHeight(0.31f),
            contentAlignment = Alignment.TopCenter) {
            if (theme >= 6) WaterSector(palette)
            auto()
        }
    }
    if (theme == 2) auto()
}

@Composable
private fun PowerAuto(
    theme: Int, running: Boolean, enabled: Boolean, description: String,
    onManual: () -> Unit, onAuto: () -> Unit
) {
    val sector = theme >= 6
    val split = theme == 2 || theme == 5
    val accent = if (theme == 5) Color(0xFF83F7B6) else Color(0xFFCAB6FF)
    val color = if (sector || theme == 1) Color.White else Color(0xFF17152B)
    val shape = RoundedCornerShape(50)
    Row(if (sector) Modifier.fillMaxSize() else Modifier.clip(shape).background(Color(0x442A3154)),
        verticalAlignment = Alignment.CenterVertically) {
        Column((if (sector) Modifier.fillMaxSize() else Modifier.clip(shape))
            .background(when { sector -> Color.Transparent; theme == 1 -> Color(0x447ABEDB); else -> accent })
            .semantics { contentDescription = description }
            .clickable(enabled = enabled, onClick = onAuto),
            horizontalAlignment = Alignment.CenterHorizontally) {
            if (sector) Spacer(Modifier.height(9.dp))
            Row(Modifier.height(48.dp).padding(horizontal = if (split) 8.dp else 14.dp),
                verticalAlignment = Alignment.CenterVertically) {
                if (!split) {
                    Icon(if (sector) Icons.Default.Bolt else Icons.Default.AutoAwesome, null, Modifier.size(18.dp), tint = color)
                    Spacer(Modifier.width(5.dp))
                }
                Text(if (running) "Стоп" else "Авто", color = color, fontSize = 14.sp, fontWeight = FontWeight.Bold)
            }
        }
        if (split) Box(Modifier.height(48.dp).clickable(enabled = !running, onClick = onManual)
            .padding(horizontal = 8.dp), contentAlignment = Alignment.Center) {
            Text("Вручную", fontSize = 13.sp, color = Color.White)
        }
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
internal fun HomeDashboard(
    library: LibrarySession,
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
                key.startsWith("provider_order_") || key.startsWith("provider_sort_") || key.startsWith("groups_") || key.startsWith("manual_selector_choices_") || key.startsWith("client_counts_") ||
                key.startsWith("updated_") || key.startsWith("upload_") || key.startsWith("download_") ||
                key.startsWith("total_") || key.startsWith("expire_") || key.startsWith("title_") ||
                key.startsWith("description_") || key.startsWith("device_limit_message_") || key.startsWith("custom_title_") ||
                key.startsWith("support_") || key.startsWith("announce_url_") || key.startsWith("webpage_") || key.startsWith("renew_") || key.startsWith("sub_expire_") ||
                key.startsWith("auto_refresh_") || key.startsWith("interval_hours_") || key.startsWith("sub_info_")
            ) {
                handler.removeCallbacks(pendingReload)
                handler.postDelayed(pendingReload, 120L)
            }
        }
        val profilePrefs = context.getSharedPreferences("vento_profiles", Context.MODE_PRIVATE)
        val profileListener = android.content.SharedPreferences.OnSharedPreferenceChangeListener { _, key ->
            if (key == "profiles" || key == "selected_manual_selector" || key == null) {
                handler.removeCallbacks(pendingReload)
                handler.postDelayed(pendingReload, 120L)
            }
        }
        profilePrefs.registerOnSharedPreferenceChangeListener(profileListener)
        subscriptionPrefs.registerOnSharedPreferenceChangeListener(listener)
        onDispose {
            handler.removeCallbacks(pendingReload)
            subscriptionPrefs.unregisterOnSharedPreferenceChangeListener(listener)
            profilePrefs.unregisterOnSharedPreferenceChangeListener(profileListener)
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
        withContext(Dispatchers.IO) {
            com.vento.vpn.platform.SubscriptionAutoRefresh.syncAll(context.applicationContext)
            com.vento.vpn.platform.SubscriptionAutoRefresh.syncOnLaunch(context.applicationContext)
        }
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
    val waterStyle = remember(homeVisible) { homeLayoutPrefs.waterStyle() }
    val appearance = remember(homeVisible) { HomeLook.read(homeLayoutPrefs) }
    val powerStyle = appearance.button
    val listStyle = appearance.servers
    var showLiveTraffic by remember { mutableStateOf(homeLayoutPrefs.getBoolean("live_traffic", true)) }
    var separateSubscriptionScroll by remember { mutableStateOf(homeLayoutPrefs.getBoolean("separate_subscription_scroll", false)) }
    // Home remains composed while Settings is open. Re-read the shared preference when returning,
    // otherwise the toggle in Settings changes disk state but the live Home UI keeps stale state.
    LaunchedEffect(homeVisible) {
        if (homeVisible) {
            showLiveTraffic = homeLayoutPrefs.getBoolean("live_traffic", true)
            separateSubscriptionScroll = homeLayoutPrefs.getBoolean("separate_subscription_scroll", false)
            homeSubscriptionSort = subscriptionUrls.mapNotNull { url ->
                val key = com.vento.vpn.platform.SubscriptionKey.stable(url)
                if (homeLayoutPrefs.contains("sort_$key")) url to homeLayoutPrefs.getInt("sort_$key", 0) else null
            }.toMap()
        }
    }
    val pingPrefs = remember { context.getSharedPreferences("vento_server_ping", Context.MODE_PRIVATE) }
    var pingHistory by remember { mutableStateOf(ListPingHistory()) }
    var pingHistoryLoaded by remember { mutableStateOf(false) }
    var listMethod by remember { mutableStateOf(SourcePingMethodPrefs.global(pingPrefs)) }
    val pingResults = pingHistory.labels[listMethod].orEmpty()
    val pingCheckedAt = pingHistory.times[listMethod].orEmpty()
    var sourcePingSettingsRevision by remember { mutableStateOf(0) }
    DisposableEffect(subscriptionPrefs) {
        val listener = android.content.SharedPreferences.OnSharedPreferenceChangeListener { _, key ->
            if (key == null || key.startsWith(SourcePingMethodPrefs.PREFIX)) sourcePingSettingsRevision++
        }
        subscriptionPrefs.registerOnSharedPreferenceChangeListener(listener)
        onDispose { subscriptionPrefs.unregisterOnSharedPreferenceChangeListener(listener) }
    }
    val sourcePingMethods = remember(subscriptionUrls, sourcePingSettingsRevision, listMethod) {
        subscriptionUrls.associateWith { SourcePingMethodPrefs.effective(subscriptionPrefs, it, listMethod) }
    }
    val sourcePingLabels = remember(sourcePingMethods, pingHistory.labels) {
        sourcePingMethods.mapValues { (_, method) -> pingHistory.labels[method].orEmpty() }
    }
    fun publishPing(method: String, labels: Map<String, String>, times: Map<String, Long>) {
        pingHistory = pingHistory.withMeasurements(method, labels, times)
    }
    DisposableEffect(pingPrefs) {
        val listener = android.content.SharedPreferences.OnSharedPreferenceChangeListener { prefs, key ->
            if (key == "ping_method" || key == null) listMethod = SourcePingMethodPrefs.global(prefs)
        }
        pingPrefs.registerOnSharedPreferenceChangeListener(listener)
        onDispose { pingPrefs.unregisterOnSharedPreferenceChangeListener(listener) }
    }
    val pingProfileIdentities = remember(profiles) { profiles.map { it.identity } }
    LaunchedEffect(pingProfileIdentities) {
        pingHistoryLoaded = false
        pingHistory = withContext(Dispatchers.IO) { readAllListPing(pingPrefs, profiles) }
        pingHistoryLoaded = true
    }
    LaunchedEffect(refreshProfilesRequest) {
        if (refreshProfilesRequest > 0) {
            val refreshed = withContext(Dispatchers.IO) { store.profiles() to store.selected()?.identity }
            profiles = refreshed.first
            selectedKey = refreshed.second
            subscriptionUrls = subscriptionPrefs.getStringSet("urls", emptySet()).orEmpty().toList().sorted()
            // The identity-keyed history effect above is the sole reload on a
            // membership change. A metadata-only refresh must not overwrite live ping results.
        }
    }
    var pingingKey by remember { mutableStateOf<String?>(null) }
    // A real proxy test performed on the Ping screen must also be visible on Home.
    // Read once on return; don't restart a scan or invalidate the catalog.
    LaunchedEffect(homeVisible) {
        if (homeVisible && pingHistoryLoaded && pingingKey == null) {
            val history = withContext(Dispatchers.IO) { readAllListPing(pingPrefs, profiles) }
            if (pingingKey == null) pingHistory = history
        }
    }
    var manualPingRequest by remember { mutableStateOf(0) }
    var pingTargetIdentities by remember { mutableStateOf<Set<String>?>(null) }
    var manualPingSource by remember { mutableStateOf<String?>(null) }
    var manualPingMethod by remember { mutableStateOf<String?>(null) }
    var sourcePingSavingFor by remember { mutableStateOf<String?>(null) }
    var sourcePingDialog by remember { mutableStateOf<SourcePingMethodSnapshot?>(null) }
    var importPingRequest by remember { mutableStateOf(false) }
    val pingBatchGeneration = remember { java.util.concurrent.atomic.AtomicLong(0L) }
    var pingActiveIdentities by remember { mutableStateOf<Set<String>>(emptySet()) }
    var pingStatus by remember { mutableStateOf("") }
    // Completed actions should not occupy a permanent row under the connected server.
    // Keep progress and errors visible; only dismiss finished informational messages.
    LaunchedEffect(pingStatus, pingingKey) {
        val completed = pingStatus.startsWith("Подписка обновлена:") ||
            pingStatus == "Подписка удалена" ||
            pingStatus.startsWith("HTTP GET напрямую (мимо VPN) завершён:") ||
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
    fun saveSourcePing(snapshot: SourcePingMethodSnapshot, method: String) {
        if (manualPingRequest != 0 || sourcePingSavingFor != null) return
        sourcePingSavingFor = snapshot.url
        subscriptionUiScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching { SourcePingMethodPrefs.save(subscriptionPrefs, snapshot, method) }
            }
            sourcePingSavingFor = null
            sourcePingSettingsRevision++
            result.onFailure { pingStatus = "Не удалось сохранить метод пинга. Откройте настройки подписки снова." }
        }
    }
    fun requestHomePing(ids: Set<String>, source: String? = null, afterImport: Boolean = false) {
        logHomeAction("HOME_PING build=${BuildConfig.CI_RUN_NUMBER} request count=${ids.size} busy=${manualPingRequest != 0}")
        if (ids.isEmpty() || manualPingRequest != 0 || sourcePingSavingFor != null) {
            Toast.makeText(context, if (ids.isEmpty()) "Нет серверов для проверки"
                else if (sourcePingSavingFor != null) "Сохраняются настройки пинга" else "Проверка уже запущена", Toast.LENGTH_SHORT).show()
            return
        }
        // An explicit check replaces the periodic background check instead of being silently ignored.
        importPingRequest = afterImport
        manualPingSource = source
        // Explicit source checks use the saved method captured at the tap.
        // Import and global checks keep their existing global policy.
        val requestedMethod = if (afterImport || source == null) listMethod
            else SourcePingMethodPrefs.effective(subscriptionPrefs, source, listMethod)
        manualPingMethod = requestedMethod
        pingTargetIdentities = ids
        val pathLabel = if (requestedMethod in setOf("tcp", "icmp")) " · напрямую (мимо VPN)" else ""
        pingStatus = if (autoConnectRunning) "Пинг запустится после AUTO" else "Проверка: ${ids.size} серверов$pathLabel"
        Toast.makeText(context, pingStatus, Toast.LENGTH_SHORT).show()
        manualPingRequest++
    }
    var pendingSelectionId by remember { mutableStateOf<String?>(null) }
    fun selectSubscriptionProfile(url: String?, profile: VpnProfile, manualGroup: String? = null) {
        if (autoConnectRunning) {
            Toast.makeText(context, "Сначала остановите автовыбор", Toast.LENGTH_SHORT).show()
            return
        }
        if (pendingSelectionId != null) return
        // Do not change the stored selection, source, or running route when the
        // active handover guard cannot verify system lockdown.
        if (TransitionProtection.blocksProfileSelection(context, profile.identity, url?.let(com.vento.vpn.platform.SubscriptionKey::stable).orEmpty())) {
            pingStatus = TransitionProtection.BLOCKED_MESSAGE
            Toast.makeText(context, pingStatus, Toast.LENGTH_LONG).show()
            logHomeAction("UI_ACTION transition_guard_blocked")
            return
        }
        pendingSelectionId = profile.identity
        pingStatus = "Переключаю выбранный сервер…"
        Toast.makeText(context, pingStatus, Toast.LENGTH_SHORT).show()
        logHomeAction("UI_ACTION build=${BuildConfig.CI_RUN_NUMBER} server_click protocol=${profile.protocol}")
        subscriptionSelectionExecutor.execute {
            val previousSelection = store.selectionRecord()
            val saved = runCatching {
                check(!TransitionProtection.blocksProfileSelection(context, profile.identity, url?.let(com.vento.vpn.platform.SubscriptionKey::stable).orEmpty())) { TransitionProtection.BLOCKED_MESSAGE }
                val manual = if (manualGroup != null) store.selectManualSelector(checkNotNull(url), manualGroup, profile)
                    else { store.select(profile); null }
                store.selectionRecord() to manual
            }
            Handler(Looper.getMainLooper()).post {
                if (pendingSelectionId != profile.identity) return@post
                saved.onSuccess { (after, manual) ->
                    val sourceKey = url?.let(com.vento.vpn.platform.SubscriptionKey::stable).orEmpty()
                    val groupRetired = manual != null && !store.validatesManualBinding(
                        checkNotNull(after.manualBinding), profile.identity, sourceKey, requireSelected = true)
                    if (groupRetired || TransitionProtection.blocksProfileSelection(context, profile.identity, sourceKey)) {
                        // Policy or publication may have changed after the worker performed its check.
                        // Compare the entire record nobody may silently erase a saved logical binding.
                        runCatching {
                            if (manual != null) store.restoreManualSelectionIfCurrent(manual)
                            else store.restoreSelectionIfCurrent(after, previousSelection)
                        }
                        pendingSelectionId = null
                        pingStatus = if (groupRetired) "Группа изменилась. Выберите сервер заново." else TransitionProtection.BLOCKED_MESSAGE
                        Toast.makeText(context, pingStatus, Toast.LENGTH_LONG).show()
                        return@post
                    }
                    selectedKey = profile.identity
                    setExpandedSubscription(url, cancelAuto = false)
                    val editor = subscriptionPrefs.edit()
                    if (url != null) {
                        editor.putString("selected_profile_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)}", profile.identity)
                            .putString("home_expanded_subscription", url)
                            .putBoolean("home_all_subscriptions_collapsed", false)
                            .putString("home_last_selected_subscription", url)
                    } else {
                        editor.remove("home_last_selected_subscription").remove("home_expanded_subscription")
                            .putBoolean("home_all_subscriptions_collapsed", true)
                    }
                    editor.putString("selected_row_title", profile.name).putString("selected_row_id", profile.identity).apply()
                    if (pendingSelectionId == profile.identity) pendingSelectionId = null
                    if (manual != null) refreshProfilesRequest++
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
    var autoPingInterval by remember { mutableStateOf(900000L) }
    var autoPingRefreshTick by remember { mutableStateOf(0) }
    LaunchedEffect(homeVisible) {
        if (homeVisible) {
            autoPingInterval = pingPrefs.getInt("list_interval_minutes", 15).coerceIn(5, 60) * 60000L
            if (manualPingRequest == 0) autoPingRefreshTick++
            while (true) {
                kotlinx.coroutines.delay(autoPingInterval)
                if (manualPingRequest == 0) autoPingRefreshTick++
            }
        }
    }
    LaunchedEffect(subscriptionUrls, profiles, refreshProfilesRequest, manualPingRequest, homeVisible, vpnState, autoConnectRunning) {
        if (!homeVisible || manualPingRequest != 0 || autoConnectRunning) return@LaunchedEffect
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
                val runImportPing = pingPrefs.getBoolean("ping_on_import", true) && listMethod == "tcp"
                if (runImportPing && !automaticDirectPingAllowed(context)) {
                    pingStatus = "Автопинг новых серверов отложен до выключения VPN (TCP напрямую)"
                    return@LaunchedEffect
                }
                val targetUrl = pendingUrls.first()
                setExpandedSubscription(targetUrl, cancelAuto = false)
                val ids = pendingUrls.flatMapTo(mutableSetOf()) { url ->
                    subscriptionPrefs.getStringSet("profiles_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)}", emptySet()).orEmpty()
                }
                if (runImportPing) {
                    val tcpIds = profiles.filter { it.identity in ids && !isUdpAutoProtocol(it.protocol) }
                        .mapTo(mutableSetOf()) { it.identity }
                    if (tcpIds.isNotEmpty()) requestHomePing(tcpIds, targetUrl, afterImport = true)
                }
                subscriptionPrefs.edit().also { editor ->
                    pendingUrls.forEach { url -> editor.remove("initial_ping_pending_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)}") }
                }.apply()
            }
        }
    }
    val isVerified = vpnState == VentoVpnService.STATUS_CONNECTED
    val isUnverifiedTunnel = vpnState == VentoVpnService.STATUS_TUN_READY
    val isConnected = isVerified || isUnverifiedTunnel
    val activeTunnelLabel = if (isVerified) "Подключено" else "Туннель активен"
    val isConnecting = vpnState == "connecting"
    val isStopping = vpnState == "stopping"
    val vpnRunning = isConnected || isConnecting || isStopping
    // TUN creation and HTTPS proof do not establish device-wide fail-closed routing.
    // Query only the live public Android policy, never infer from the TUN state.
    var homeLockdownConfirmed by remember { mutableStateOf(false) }
    LaunchedEffect(vpnState, homeVisible) {
        if (homeVisible) {
            while (true) {
                homeLockdownConfirmed = withContext(Dispatchers.IO) { VentoVpnService.systemLockdownConfirmed() }
                delay(2000L)
            }
        } else homeLockdownConfirmed = false
    }
    val vpnStatusPrefs = remember(context) {
        context.getSharedPreferences(VentoVpnService.STATUS_PREFS, Context.MODE_PRIVATE)
    }
    // Read the profile confirmed by the VPN service, not merely the profile selected in the UI.
    val connectedProfileIdentity = remember(vpnState, selectionRevision) {
        if (isConnected) {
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
        if (connectedProfileIdentity != null) profiles.firstOrNull { it.identity == connectedProfileIdentity }
        else profiles.firstOrNull { it.identity == selectedKey }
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
    val highlightedIdentity = connectedProfileIdentity ?: selectedKey
    val highlightedManualBinding = remember(preparedCatalog, highlightedIdentity, selectionRevision, pendingSelectionId, vpnState) {
        if (connectedProfileIdentity != null) vpnStatusPrefs.getString(VentoVpnService.KEY_ACTIVE_MANUAL_SELECTOR, null)
        else store.currentManualBinding()
    }
    val publishedSelection = remember(preparedCatalog, highlightedIdentity, selectionRevision, pendingSelectionId, highlightedManualBinding) {
        val title = when (highlightedIdentity) {
            subscriptionPrefs.getString("home_auto_title_id", null) -> subscriptionPrefs.getString("home_auto_title", null)
            subscriptionPrefs.getString("selected_row_id", null) -> subscriptionPrefs.getString("selected_row_title", null)
            else -> null
        }
        preparedCatalog?.selectedPublishedRow(highlightedIdentity,
            subscriptionPrefs.getString("home_last_selected_subscription", null), title, highlightedManualBinding)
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
    val openedPings = if (openedSort == 2 && pingingKey == null)
        openedSource?.url?.let { sourcePingLabels[it] }.orEmpty() else emptyMap()
    val openedRows = remember(openedSource, openedSort, openedFlat, openedQuery, openedPings) {
        openedSource?.let { homePreparedRows(it, openedSort, openedFlat, openedQuery, openedPings) }.orEmpty()
    }

    // Automatic checks sample a small batch; manual and per-subscription checks run in parallel.
    val activePingMethod = if (manualPingRequest > 0 && !importPingRequest) manualPingMethod ?: listMethod else listMethod
    LaunchedEffect(pingProfileIdentities, activePingMethod, manualPingRequest, pingHistoryLoaded, autoPingRefreshTick,
        autoConnectRunning, isConnecting, isStopping, isConnected) {
        // Manual TCP/ICMP is an explicit direct diagnostic. A background or
        // import-triggered check must not expose physical DNS/TCP while any
        // VPN is active or starting, even during a UI state transition.
        val automatic = manualPingRequest == 0 || importPingRequest
        if (automatic && (autoConnectRunning || !automaticDirectPingAllowed(context))) {
            if (importPingRequest) {
                pingBatchGeneration.incrementAndGet()
                manualPingRequest = 0
                manualPingSource = null
                manualPingMethod = null
                pingTargetIdentities = null
                importPingRequest = false
                pingActiveIdentities = emptySet()
                pingingKey = null
                pingStatus = "Автопинг остановлен: VPN активен. Ручной TCP-пинг доступен напрямую."
            }
            return@LaunchedEffect
        }
        // Never compete with manual VPN startup or AUTO for physical DNS/sockets.
        if (!pingHistoryLoaded || autoConnectRunning || isConnecting || isStopping) return@LaunchedEffect
        val batchGeneration = pingBatchGeneration.incrementAndGet()
        val forceAll = manualPingRequest > 0
        val method = activePingMethod
        if (importPingRequest && method != "tcp") {
            importPingRequest = false
            manualPingRequest = 0
            manualPingSource = null
            manualPingMethod = null
            pingTargetIdentities = null
            return@LaunchedEffect
        }
        val icmp = method == "icmp"
        val proxy = method == "proxy_get" || method == "proxy_head"
        if (!forceAll && method != "tcp") return@LaunchedEffect
        try {
        // Manual checks remain available; this preference controls only background auto-ping.
        if (!forceAll && (!homeVisible || !pingPrefs.getBoolean("auto_ping_enabled", true))) return@LaunchedEffect
        val now = System.currentTimeMillis()
        val lastAutomaticPingStartedAt = pingPrefs.getLong("home_auto_ping_last_started_at", 0L)
        if (!forceAll && now - lastAutomaticPingStartedAt in 0 until autoPingInterval) return@LaunchedEffect
        val requested = pingTargetIdentities
        // Sorting/filtering hundreds of profile identities must not block a tap.
        val profileSnapshot = profiles
        val checkedSnapshot = pingCheckedAt
        val candidates = withContext(Dispatchers.Default) {
            if (forceAll && requested != null) profileSnapshot.filter { it.identity in requested }
            else if (forceAll) profileSnapshot
            else profileSnapshot.filter { profile ->
                val lastChecked = checkedSnapshot[profile.identity] ?: 0L
                !isUdpAutoProtocol(profile.protocol) && now - lastChecked >= autoPingInterval
            }.sortedBy { checkedSnapshot[it.identity] ?: 0L }.take(12)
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
            if (proxy) {
                val verb = if (method == "proxy_head") "HEAD" else "GET"
                if (vpnRunning) {
                    pingStatus = "Для проверки других серверов через Proxy $verb отключите VPN"
                    Toast.makeText(context, pingStatus, Toast.LENGTH_LONG).show()
                } else {
                    pingingKey = "batch"
                    var ok = 0
                    var checked = 0
                    val job = coroutineContext[kotlinx.coroutines.Job]
                    val stopped = {
                        job?.isActive == false || pingBatchGeneration.get() != batchGeneration
                    }
                    for (chunk in candidates.chunked(com.vento.vpn.platform.VentoMethodBatchConfig.MAX_PARALLEL)) {
                        if (stopped() || method != (manualPingMethod ?: listMethod)) break
                        pingStatus = "Proxy $verb · ${checked + 1}–${checked + chunk.size} из ${candidates.size}"
                        val measured = withContext(Dispatchers.IO) {
                            VentoProbeSession.measureHttpChunk(context, chunk, verb, stopped)
                        } ?: break
                        if (stopped() || method != (manualPingMethod ?: listMethod)) break
                        // A stopped or displaced session returns no results; never
                        // persist a cancellation as a failed server or as freshness.
                        val at = System.currentTimeMillis()
                        val history = pingPrefs.edit()
                        val values = linkedMapOf<String, String>()
                        val times = linkedMapOf<String, Long>()
                        chunk.forEach { profile ->
                            val id = profile.identity
                            val result = measured[id] ?: return@forEach
                            val success = result.error.isBlank() && result.delayMillis > 0L
                            val value = if (success) "${result.delayMillis} мс · $verb" else "Нет ответа · $verb"
                            if (success) ok++
                            checked++
                            history.putString("$id:list:$method", value).putLong("$id:list:$method:at", at)
                            values[id] = value
                            times[id] = at
                        }
                        history.apply()
                        publishPing(method, values, times)
                        pingActiveIdentities = pingActiveIdentities - values.keys
                    }
                    if (pingBatchGeneration.get() == batchGeneration) {
                        pingStatus = if (checked == candidates.size)
                            "Проверено: $verb · успешных $ok из $checked"
                        else "Проверка остановлена: $verb · успешных $ok, проверено $checked из ${candidates.size}"
                        logHomeAction("HOME_PING finish checked=$checked method=$verb ok=$ok")
                    }
                }
                if (pingBatchGeneration.get() != batchGeneration) return@LaunchedEffect
                manualPingSource = null
                manualPingMethod = null
                pingTargetIdentities = null
                importPingRequest = false
                manualPingRequest = 0
                return@LaunchedEffect
            }
            val tcpCandidates = if (icmp) candidates else candidates.filterNot { isUdpAutoProtocol(it.protocol) }
            val udpCandidates = if (icmp) emptyList() else candidates.filter { isUdpAutoProtocol(it.protocol) }
            pingStatus = if (forceAll) "Проверка напрямую (мимо VPN): ${candidates.size} серверов…" else "Фоновый TCP-пинг · VPN выключен"
            pingingKey = "batch"
            val connectTimeout = pingPrefs.getInt("list_timeout_ms", 700).coerceIn(500, 3000)
            val checked = if (tcpCandidates.isEmpty()) emptyList() else withContext(Dispatchers.IO) {
                val network = AndroidDefaultNetworkMonitor.findPhysicalNetwork(context)
                    ?: return@withContext emptyList()
                val endpoints = directPingEndpoints(tcpCandidates.map {
                    DirectPingTarget(it.identity, it.server, it.port)
                }, icmp)
                // Aliases share a direct port/echo measurement, never a proxy result.
                // Keep bounded parallelism independent of the number of published rows.
                val parallelism = minOf(16, endpoints.size)
                val manager = context.getSystemService(Context.CONNECTIVITY_SERVICE) as android.net.ConnectivityManager
                val iface = manager.getLinkProperties(network)?.interfaceName
                val job = coroutineContext[kotlinx.coroutines.Job]
                val backgroundBlocked = java.util.concurrent.atomic.AtomicBoolean(false)
                val cancelled = {
                    job?.isActive == false || pingBatchGeneration.get() != batchGeneration ||
                        (automatic && (backgroundBlocked.get() || !directBackgroundStateAllowed(vpnStatusPrefs)))
                }
                fun ownsEchoInterface(): Boolean = runCatching {
                    val caps = manager.getNetworkCapabilities(network) ?: return@runCatching false
                    !iface.isNullOrBlank() &&
                        caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                        !caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN) &&
                        manager.getLinkProperties(network)?.interfaceName == iface
                }.getOrDefault(false)
                val batch = DirectPingBatch(connectTimeout, { network.getAllByName(it).toList() },
                    { network.socketFactory.createSocket() },
                    if (icmp) ({ address, timeout ->
                        check(ownsEchoInterface()) { "ICMP: physical network changed" }
                        val echo = com.vento.vpn.platform.PhysicalIcmpEcho.measure(manager, network, address, timeout) { !cancelled() }
                        check(ownsEchoInterface()) { "ICMP: physical network changed" }
                        check(echo.status == com.vento.vpn.platform.PhysicalIcmpEcho.Status.REPLY) { "ICMP: " + echo.stage }
                        echo.ms.toLong()
                    }) else null,
                    isCancelled = cancelled)
                val backgroundWatch = if (automatic) watchAutomaticDirectPing(context) {
                    backgroundBlocked.set(true)
                    batch.close()
                } else null
                val executor = Executors.newFixedThreadPool(parallelism) { task ->
                    Thread(task, "Vento-list-ping").apply { isDaemon = true }
                }
                try {
                    val completion = java.util.concurrent.ExecutorCompletionService<List<Pair<String, String>>>(executor)
                    endpoints.forEach { endpoint ->
                        completion.submit(Callable {
                            val value = batch.measure(endpoint)
                            endpoint.identities.map { it to value }
                        })
                    }
                    val waveCount = (endpoints.size + parallelism - 1) / parallelism
                    val deadline = System.nanoTime() + java.util.concurrent.TimeUnit.MILLISECONDS.toNanos(
                        waveCount * (2_000L + 2L * connectTimeout) + 1_000L
                    )
                    val results = mutableListOf<Pair<String, String>>()
                    val pending = ArrayList<Pair<String, String>>(8)
                    var lastPublished = SystemClock.elapsedRealtime()
                    suspend fun flushResults() {
                        coroutineContext.ensureActive()
                        if (pending.isEmpty() || pingBatchGeneration.get() != batchGeneration ||
                            (automatic && backgroundBlocked.get())) return
                        val batch = pending.toMap()
                        pending.clear()
                        val checkedAt = System.currentTimeMillis()
                        val editor = pingPrefs.edit()
                        batch.forEach { (identity, value) ->
                            if (icmp) editor.putString("$identity:list:icmp", value).putLong("$identity:list:icmp:at", checkedAt)
                            else editor.putString(identity, value).putLong("${identity}:checked_at", checkedAt)
                        }
                        editor.apply()
                        val completed = results.size
                        withContext(Dispatchers.Main) {
                            if (pingBatchGeneration.get() == batchGeneration) {
                                publishPing(method, batch, batch.keys.associateWith { checkedAt })
                                pingActiveIdentities = pingActiveIdentities - batch.keys
                                pingStatus = "Проверено: $completed из ${candidates.size}"
                            }
                        }
                        lastPublished = SystemClock.elapsedRealtime()
                    }
                    var completedEndpoints = 0
                    while (completedEndpoints < endpoints.size) {
                        coroutineContext.ensureActive()
                        val remaining = deadline - System.nanoTime()
                        if (remaining <= 0L) break
                        val future = completion.poll(minOf(remaining, 120_000_000L), java.util.concurrent.TimeUnit.NANOSECONDS)
                        val item = future?.let { runCatching { it.get() }.getOrNull() }
                        if (future != null) completedEndpoints++
                        if (item != null && item.none { it.second == "Отменено" }) {
                            results += item
                            pending += item
                        }
                        if (automatic && backgroundBlocked.get()) break
                        if (pending.size >= 8 || SystemClock.elapsedRealtime() - lastPublished >= 120L) flushResults()
                    }
                    flushResults()
                    results
                } finally {
                    backgroundWatch?.close()
                    batch.close()
                    executor.shutdownNow()
                }
            }
            if (automatic && !automaticDirectPingAllowed(context)) {
                if (importPingRequest) {
                    importPingRequest = false
                    manualPingRequest = 0
                    manualPingSource = null
                    manualPingMethod = null
                    pingTargetIdentities = null
                    pingStatus = "Автопинг остановлен: сеть или VPN изменились"
                }
                return@LaunchedEffect
            }
            if (pingBatchGeneration.get() != batchGeneration) return@LaunchedEffect
            // UDP protocols cannot be measured by a TCP handshake. A manual check
            // runs the real headless proxy test only while the core is available.
            // Never interrupt an active VPN, AUTO or another diagnostic session.
            var udpChecked = 0
            var udpOk = 0
            if (forceAll && !automatic && !vpnRunning && pingPrefs.getBoolean("list_udp_checks", true)) for ((index, profile) in udpCandidates.withIndex()) {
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
                publishPing(method, mapOf(profile.identity to measurement.first), mapOf(profile.identity to measurement.second))
                pingActiveIdentities = pingActiveIdentities - profile.identity
            }
            pingActiveIdentities = emptySet()
            pingingKey = null
            val tcpOk = checked.count { it.second.firstOrNull()?.isDigit() == true }
            val totalChecked = checked.size + udpChecked
            val skippedUdp = udpCandidates.size - udpChecked
            pingStatus = "Проверено: $totalChecked из ${candidates.size}" +
                (if (tcpCandidates.isNotEmpty()) " · ${if (icmp) "ICMP" else "TCP"}: $tcpOk из ${checked.size}" else "") +
                (if (udpCandidates.isNotEmpty()) " · URLTest UDP: $udpOk из $udpChecked" else "") +
                (if (skippedUdp > 0) " · UDP без замера: $skippedUdp (проверьте режим UDP, VPN и доступность сети)" else "")
            if (forceAll) {
                logHomeAction("HOME_PING build=${BuildConfig.CI_RUN_NUMBER} finish checked=$totalChecked tcp_ok=$tcpOk udp=$udpChecked")
                Toast.makeText(context, pingStatus, Toast.LENGTH_LONG).show()
            }
        }
        if (forceAll && pingBatchGeneration.get() == batchGeneration) {
            importPingRequest = false
            manualPingRequest = 0
            manualPingSource = null
            manualPingMethod = null
            pingTargetIdentities = null
        }
        } catch (cancelled: kotlinx.coroutines.CancellationException) {
            throw cancelled
        } catch (error: Exception) {
            if (pingBatchGeneration.get() == batchGeneration) {
                pingStatus = "Ошибка проверки: ${error.message.orEmpty()}"
                logHomeAction("HOME_PING build=${BuildConfig.CI_RUN_NUMBER} failed type=${error.javaClass.simpleName}")
                if (forceAll) {
                    importPingRequest = false
                    manualPingRequest = 0
                    manualPingSource = null
                    manualPingMethod = null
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
        pingStatus = "HTTP GET напрямую (мимо VPN): 0 из ${snapshot.size}"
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
                            val connection = network.openConnection(java.net.URL("$scheme://${profile.server}:${profile.port}/"), java.net.Proxy.NO_PROXY) as java.net.HttpURLConnection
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
                        pingStatus = "HTTP GET напрямую (мимо VPN): $completedCount из ${snapshot.size}"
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

    var smallerFormat by remember { mutableStateOf<Triple<String,String,Pair<Int,Int>>?>(null) }
    fun refreshHomeSubscription(url: String, requestedMode: String? = null, showFeedback: Boolean = true, approvedSize: Pair<Int,Int>? = null,
                                onComplete: ((Boolean) -> Unit)? = null) {
        if (!url.startsWith("https://", true) || url in refreshingSubscriptionUrls || url !in subscriptionUrls) {
            onComplete?.invoke(false)
            return
        }
        if (url !in refreshingSubscriptionUrls) {
            refreshingSubscriptionUrls = refreshingSubscriptionUrls + url
            pingStatus = "Обновляю подписку…"
            if (showFeedback) Toast.makeText(context, pingStatus, Toast.LENGTH_SHORT).show()
            Thread({
                val result = refreshHomeSubscriptionResult(context, subscriptionPrefs, store, url, requestedMode, approvedSize)
                Handler(Looper.getMainLooper()).post {
                    refreshingSubscriptionUrls = refreshingSubscriptionUrls - url
                    result.onSuccess { count ->
                        refreshProfilesRequest++
                        pingStatus = "Подписка обновлена: $count серверов"
                        if (showFeedback) Toast.makeText(context, pingStatus, Toast.LENGTH_SHORT).show()
                    }.onFailure { error ->
                        if (error is SubscriptionRequestIdentity.SmallerSubscriptionException && requestedMode != null && requestedMode != "@auto")
                            smallerFormat = Triple(url, requestedMode, error.previous to error.received)
                        val reason = if (error is SubscriptionRequestIdentity.SmallerSubscriptionException) "smaller_response_preserved" else "update_failed"
                        logHomeAction("HOME_REFRESH failed reason=$reason")
                        pingStatus = if (error is SubscriptionRequestIdentity.SmallerSubscriptionException) error.message.orEmpty()
                        else "Ошибка обновления: ${error.message ?: "неизвестная ошибка"}"
                        if (showFeedback) Toast.makeText(context, pingStatus, Toast.LENGTH_LONG).show()
                    }
                    onComplete?.invoke(result.isSuccess)
                }
            }, "Vento-home-subscription-refresh").start()
        }
    }

    fun refreshAllSources(urls: List<String>) {
        if (library.bulkRunning) return
        val remote = urls.distinct().filter { it.startsWith("https://", true) }
        if (remote.isEmpty()) return
        library.bulkRunning = true
        var succeeded = 0
        fun next(index: Int) {
            if (index >= remote.size) {
                library.bulkRunning = false
                library.bulkProgress = "Обновлено: $succeeded из ${remote.size}" +
                    if (succeeded < remote.size) " · Проверьте подключения к остальным источникам" else ""
                return
            }
            library.bulkProgress = "Обновление ${index + 1} из ${remote.size}"
            refreshHomeSubscription(remote[index], showFeedback = false) { ok ->
                if (ok) succeeded++
                next(index + 1)
            }
        }
        next(0)
    }
    fun cancelManualPing() {
        if (manualPingRequest == 0) return
        pingBatchGeneration.incrementAndGet()
        importPingRequest = false
        manualPingRequest = 0
        manualPingSource = null
        manualPingMethod = null
        pingTargetIdentities = null
        pingActiveIdentities = emptySet()
        pingingKey = null
        pingStatus = "Проверка остановлена"
    }
    val sessionSelection = selectedKey
    val sessionPending = pendingSelectionId
    val sessionPings = pingResults
    val sessionChecking = pingActiveIdentities
    val sessionManual = manualPingRequest != 0
    val sessionMessage = pingStatus
    val sessionRefreshing = refreshingSubscriptionUrls
    val sessionCatalog = preparedCatalog
    androidx.compose.runtime.SideEffect {
        library.catalog = sessionCatalog
        library.selected = sessionSelection
        library.publishedRow = publishedSelection
        library.hasManualBinding = highlightedManualBinding != null
        library.active = connectedProfileIdentity
        library.verified = isVerified
        library.pending = sessionPending
        library.pings = sessionPings
        library.sourcePings = sourcePingLabels
        library.sourceChecking = sourcePingMethods.mapValues { (url, method) ->
            if (method != activePingMethod || (manualPingRequest != 0 && manualPingSource != null && manualPingSource != url))
                emptySet() else pingActiveIdentities
        }
        library.globalPingMethod = listMethod
        library.manualSource = manualPingSource
        library.sourcePingSaving = sourcePingSavingFor != null
        library.saveSourcePing = ::saveSourcePing
        library.checking = sessionChecking
        library.manual = sessionManual
        library.message = sessionMessage
        library.refreshing = sessionRefreshing
        library.ping = { ids, source -> requestHomePing(ids, source) }
        library.cancelPing = ::cancelManualPing
        library.refresh = { refreshHomeSubscription(it) }
        library.refreshAll = ::refreshAllSources
        library.select = { url, profile -> selectSubscriptionProfile(url, profile) }
        library.selectManual = { url, tag, profile -> selectSubscriptionProfile(url, profile, tag) }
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
            val autoControl: @Composable () -> Unit = {
                PowerAuto(
                    theme = powerStyle, running = autoConnectRunning,
                    enabled = autoConnectRunning || (profiles.isNotEmpty() && !isConnecting && !isStopping),
                    description = when {
                        autoConnectRunning -> "ОТМЕНИТЬ АВТО"
                        expandedHomeSubscription != null -> "АВТО · ЭТА ПОДПИСКА"
                        subscriptionUrls.isNotEmpty() -> "АВТО · ВЫБЕРИТЕ ПОДПИСКУ"
                        else -> "АВТО · WI-FI / LTE"
                    },
                    onManual = onOpenServers,
                    onAuto = {
                        val scope = mainAutoCandidates
                        logHomeAction("UI_ACTION build=${BuildConfig.CI_RUN_NUMBER} auto_click ready=$catalogReady count=${scope?.identities?.size ?: 0}")
                        when {
                            autoConnectRunning -> onAutoConnect(preferredAutoMode(context), scope ?: AutoCandidateScope(emptyMap()))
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
                            else -> onAutoConnect(preferredAutoMode(context), scope)
                        }
                    }
                )
            }
        Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(3.dp)) {
        Row(
            Modifier.fillMaxWidth().height(48.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            IconButton(onClick = onOpenSettings, modifier = Modifier.size(36.dp)) {
                Icon(Icons.Default.Settings, contentDescription = "Настройки", tint = Color(0xFFE7E4F5), modifier = Modifier.size(19.dp))
            }
                Row(Modifier.weight(1f).padding(start = 4.dp), verticalAlignment = Alignment.CenterVertically) {
                    VentoMark(appearance.background, Modifier.size(29.dp, 21.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("Vento", fontWeight = FontWeight.Bold, fontSize = 16.sp, maxLines = 1)
                }
                if (powerStyle == 3) autoControl()
                val showStatusMessage = vpnMessage == TransitionProtection.BLOCKED_MESSAGE || isConnecting || isStopping || isUnverifiedTunnel || vpnState == VentoVpnService.STATUS_FAILED ||
                    autoConnectRunning || vpnMessage.startsWith("Auto") || vpnMessage.startsWith("Откройте нужную подписку") || vpnMessage.startsWith("В выбранной подписке") || (vpnMessage.startsWith("Подключено:") && (!isConnected || selectedProfile == null)) ||
                    vpnMessage.startsWith("Все ") || vpnMessage.startsWith("Нет подходящих серверов") || vpnMessage.startsWith("Нет серверов") || vpnMessage.startsWith("Первые TCP") || vpnMessage.startsWith("Ошибка Auto") || vpnMessage.startsWith("Для первичной HTTPS") ||
                    vpnMessage.startsWith("Автоподключение отменено") || vpnMessage.startsWith("AUTO не нашёл") ||
                    vpnMessage.startsWith("Не удалось подключиться") || vpnMessage.startsWith("Быстрый AUTO") ||
                    vpnMessage.startsWith("AUTO:") || vpnMessage.startsWith("Нет LTE-серверов") || vpnMessage.startsWith("Нет обычных серверов") ||
                    vpnMessage.startsWith("Нет физической сети") || vpnMessage.startsWith("Сеть изменилась")
                CompactHomeConnectionStatus(
                    state = vpnState,
                    message = vpnMessage.takeIf { showStatusMessage }.orEmpty(),
                    autoRunning = autoConnectRunning,
                    lockdownConfirmed = homeLockdownConfirmed
                )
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
            colors = CardDefaults.cardColors(containerColor = if (appearance.background == 0) MaterialTheme.colorScheme.background else Color.Transparent)
        ) {
            Column(
                Modifier.fillMaxWidth().padding(vertical = 4.dp, horizontal = 16.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(2.dp)
            ) {
                EnergyPowerButton(waterStyle, powerStyle, isConnected, isConnecting, isStopping,
                    elapsed = { connectionElapsedSeconds }, onClick = onToggleVpn, auto = autoControl, verified = isVerified)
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
                    val selectedTitle = subscriptionPrefs.getString("selected_row_title", null)?.takeIf { title ->
                        subscriptionPrefs.getString("selected_row_id", null) == profile.identity &&
                            (source?.groups?.any { it.group.name == title && it.members.any { member -> member.identity == profile.identity } } == true ||
                                displayProfile.name == title)
                    }
                    val publishedTitle = preparedCatalog?.publishedSelectionTitle(publishedSelection)
                    Text((if (highlightedManualBinding != null) publishedTitle else autoTitle ?: selectedTitle ?: publishedTitle ?: logicalTitle) ?: displayProfile.displayServerTitle(), color = Color.White, fontWeight = FontWeight.SemiBold,
                        style = MaterialTheme.typography.bodyMedium)
                    if (showLiveTraffic && isConnected) LiveTraffic(connectedProfileIdentity)
                } ?: Text(
                    if (connectedProfileIdentity != null) vpnStatusPrefs.getString(VentoVpnService.KEY_ACTIVE_PROFILE_NAME, null)
                        ?: "Туннель активен" else "Сервер не выбран",
                    color = Color(0xFFB7BCE0), style = MaterialTheme.typography.bodySmall
                )
            }
        }

            if (listStyle == 2 && subscriptionUrls.isNotEmpty()) {
                Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    subscriptionUrls.forEach { url ->
                        val source = preparedCatalog?.sources?.get(url)
                        if (source != null) {
                            FilterChip(selected = expandedHomeSubscription == url,
                                onClick = { setExpandedSubscription(if (expandedHomeSubscription == url) null else url) },
                                colors = FilterChipDefaults.filterChipColors(
                                    selectedContainerColor = Color(0xFF226454), selectedLabelColor = Color.White),
                                label = { Text(source.title + "  " + source.connectableCount) })
                        }
                    }
                }
            }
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
                if (manualPingRequest != 0) {
                    TextButton(onClick = { cancelManualPing() }) { Text("Стоп") }
                }
                if (pingActiveIdentities.isNotEmpty()) {
                    if (homeVisible) HomePingLiveBars()
                    Text("${pingActiveIdentities.size}", color = Accent, style = MaterialTheme.typography.labelSmall)
                }
            }
        }
        }
    }

    val sections = subscriptionUrls.mapNotNull { url ->
        if (listStyle == 2 && expandedHomeSubscription != url) return@mapNotNull null
        val prepared = preparedCatalog?.sources?.get(url) ?: return@mapNotNull null
        androidx.compose.runtime.key(url) {
            val expanded = expandedHomeSubscription == url
            val sourceProfiles = prepared.profiles
            val sourcePings = sourcePingLabels[url].orEmpty()
            val sourceChecking = if (sourcePingMethods[url] != activePingMethod ||
                (manualPingRequest != 0 && manualPingSource != null && manualPingSource != url))
                emptySet() else pingActiveIdentities
            val subscriptionKey = prepared.key
            val subscriptionGroups = prepared.groups
            val displaySubscriptionTitle = prepared.title
            val headerTint = lookTint(listStyle, subscriptionKey)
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
            val logicalTotal = prepared.connectableCount
            // One provider list, not nested Ordinary/LTE tabs. Both sections remain
            // in the source order; LTE membership is used by AUTO, independently.
            val logicalRows = if (expanded) openedRows else emptyList()
            val rowContent: @Composable (SubscriptionServerRow) -> Unit = { row ->
                when (row) {
                    is SubscriptionServerRow.Auto -> {
                        val group = row.presented.group
                        val members = row.presented.members
                        val primary = row.presented.primaryMember()
                        var manualPicker by remember(url, row.key) { mutableStateOf(false) }
                        val active = publishedSelection?.first == url && publishedSelection?.second == row.key
                        val pending = primary != null && (pendingSelectionId == primary.identity || (isConnecting && selectedKey == primary.identity))
                        val enabled = !group.isHeader() && !group.isUnavailable() && members.isNotEmpty() && !autoConnectRunning && (!vpnRunning || isConnected)
                        ProviderServerRow(
                            look = listStyle, title = group.name, profile = primary, group = group, description = group.description,
                            marker = group.isHeader(), selected = active, enabled = enabled,
                            status = when { group.isUnavailable() -> "Не поддерживается"; active && isConnected -> activeTunnelLabel; pending && !group.isAutomatic() -> "Подключение…"; row.presented.isManualSelector && primary == null -> "Выберите сервер"; else -> null },
                            onClick = {
                                if (group.isAutomatic()) {
                                    logHomeAction("UI_ACTION build=${BuildConfig.CI_RUN_NUMBER} provider_auto_click count=${members.size}")
                                    Toast.makeText(context, "AUTO: проверяю серверы группы…", Toast.LENGTH_SHORT).show()
                                    onAutoConnect(preferredAutoMode(context), providerGroupAutoScope(url, row.presented))
                                } else if (row.presented.isManualSelector) {
                                    if (primary == null) manualPicker = true
                                    else selectSubscriptionProfile(url, primary.withDisplayName(group.name), group.tag)
                                } else primary?.let { selectSubscriptionProfile(url, it.withDisplayName(group.name)) }
                            }
                        ) {
                            if (group.isAutomatic() && !group.isUnavailable() && members.isNotEmpty()) {
                                val ids = members.map { it.identity }
                                HomePingAction(bestGroupMemberPing(ids.map { sourcePings[it] }),
                                    ids.any { it in sourceChecking }, manualPingRequest == 0,
                                    groupMemberMeasurement = true) {
                                    requestHomePing(ids.toSet(), url)
                                }
                            } else if (group.isAutomatic()) ProviderRowChevron()
                            else if (row.presented.isManualSelector) {
                                ManualSelectorPickerButton(enabled && pendingSelectionId == null) { manualPicker = true }
                                if (primary != null) HomePingAction(sourcePings[primary.identity], primary.identity in sourceChecking, manualPingRequest == 0) {
                                    requestHomePing(setOf(primary.identity), url)
                                }
                            } else if (primary != null && !group.isUnavailable()) HomePingAction(sourcePings[primary.identity], primary.identity in sourceChecking, manualPingRequest == 0) {
                                requestHomePing(setOf(primary.identity), url)
                            }
                        }
                        if (manualPicker) ManualSelectorDialog(row.presented, { manualPicker = false }) { member ->
                            manualPicker = false
                            selectSubscriptionProfile(url, member.withDisplayName(group.name), group.tag)
                        }
                    }
                    is SubscriptionServerRow.Node -> {
                        val profile = row.profile
                        val active = publishedSelection?.first == url &&
                            (if (openedFlat) profile.identity == highlightedIdentity else publishedSelection?.second == row.key)
                        val pending = pendingSelectionId == profile.identity || (isConnecting && active)
                        ProviderServerRow(look = listStyle, title = profile.displayServerTitle(), profile = profile,
                            description = profile.description, selected = active, enabled = !autoConnectRunning,
                            status = when { active && isConnected && profile.identity == connectedProfileIdentity -> activeTunnelLabel; pending -> "Подключение…"; else -> null },
                            onClick = { selectSubscriptionProfile(url, profile) }) {
                            HomePingAction(sourcePings[profile.identity], profile.identity in sourceChecking, manualPingRequest == 0) {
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
                        colors = CardDefaults.cardColors(containerColor = if (listStyle == 0) ProviderHeaderBackground else lookBase(listStyle)),
                        border = androidx.compose.foundation.BorderStroke(1.dp, if (listStyle == 0) Color(0xFF2A3953) else headerTint.copy(alpha = .42f))
                    ) {
                        Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(0.dp)) {
                            Row(
                                modifier = Modifier.fillMaxWidth().then(if (listStyle == 7) Modifier.background(headerTint.copy(alpha = .15f)) else Modifier)
                        .lookWaves(listStyle, banner = true).padding(horizontal = 4.dp, vertical = 3.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Row(
                                    Modifier.weight(1f).combinedClickable(
                                        onClick = { setExpandedSubscription(if (expanded) null else url) },
                                        onLongClick = { homePendingDeleteSubscription = url }
                                    ).padding(vertical = 5.dp),
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                    if (listStyle == 3) {
                        Box(Modifier.size(24.dp).background(headerTint.copy(alpha = .24f), RoundedCornerShape(6.dp)),
                            contentAlignment = Alignment.Center) {
                            Text(displaySubscriptionTitle.take(1).uppercase(), color = Color.White, fontWeight = FontWeight.Bold)
                        }
                    }
                                    Icon(if (expanded) Icons.Default.ExpandLess else Icons.Default.ExpandMore, "Свернуть или раскрыть подписку", tint = if (listStyle == 0) Accent else headerTint, modifier = Modifier.size(19.dp))
                                    Spacer(Modifier.width(5.dp))
                                    Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(1.dp)) {
                                        Text(displaySubscriptionTitle, color = Color.White, fontWeight = FontWeight.SemiBold, style = MaterialTheme.typography.bodySmall)
                                        val activeInSource = sourceProfiles.any { it.identity == connectedProfileIdentity && isConnected }
                                        val sourceFeedback = when {
                                            url in refreshingSubscriptionUrls -> " · Обновление…"
                                            manualPingRequest != 0 && manualPingSource == url -> " · Проверка…"
                                            activeInSource -> " · $activeTunnelLabel"
                                            else -> ""
                                        }
                                        Text(if (expanded) providerHeaderSubtitle(prepared) + sourceFeedback else "Серверов: $logicalTotal$sourceFeedback",
                                            color = if (activeInSource) Color(0xFF72E6A2) else Muted, style = MaterialTheme.typography.labelSmall, maxLines = 2)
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
                                    enabled = url.startsWith("https://", true) && url !in refreshingSubscriptionUrls && !library.bulkRunning,
                                    running = url in refreshingSubscriptionUrls,
                                    onClick = { refreshHomeSubscription(url) }
                                )
                                SubscriptionToolbarIcon(
                                    icon = Icons.Default.Speed,
                                    description = if (manualPingRequest != 0 && manualPingSource == url) "Остановить пинг" else "Проверить пинг этой подписки",
                                    enabled = sourceProfiles.isNotEmpty() && sourcePingSavingFor == null && (manualPingRequest == 0 || manualPingSource == url),
                                    running = manualPingRequest != 0 && manualPingSource == url,
                                    onClick = {
                                        if (manualPingRequest != 0) cancelManualPing()
                                        else requestHomePing(prepared.autoScope.identities, url)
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
                                        containerColor = Panel, modifier = Modifier.widthIn(min = 208.dp, max = 260.dp)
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
                                                text = { Text("Метод пинга") },
                                                leadingIcon = { Icon(Icons.Default.Speed, null) },
                                                enabled = manualPingRequest == 0 && sourcePingSavingFor == null,
                                                onClick = {
                                                    subscriptionMenuFor = null
                                                    sourcePingDialog = SourcePingMethodPrefs.capture(subscriptionPrefs, url)
                                                }
                                            )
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
                            if (expanded) ProviderSubscriptionInfo(prepared)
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
                                            modifier = Modifier.fillMaxWidth().padding(horizontal = 8.dp, vertical = 4.dp),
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
                                        modifier = Modifier.fillMaxWidth().padding(horizontal = 8.dp),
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
                                        } else Text("$logicalTotal записей", color = Muted, style = MaterialTheme.typography.labelSmall, modifier = Modifier.weight(1f))
                                        ServerSortMenu(sortMode, compact = true) { next ->
                                            homeSubscriptionSort = homeSubscriptionSort + (url to next)
                                            homeLayoutPrefs.edit().putInt("sort_$subscriptionKey", next).apply()
                                        }
                                    }
                                    if (includeRows) {
                                        LazyColumn(
                                            modifier = Modifier.fillMaxWidth().heightIn(max = 420.dp),
                                            verticalArrangement = Arrangement.spacedBy(0.dp),
                                            contentPadding = PaddingValues(0.dp)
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
                horizontalPadding = 0.dp,
                verticalPadding = 0.dp
            )
        }
    }

    val standaloneSection = if (standaloneHomeProfiles.isNotEmpty()) {
        val rowContent: @Composable (VpnProfile) -> Unit = { profile ->
                                val active = profile.identity == selectedKey
                                Row(Modifier.fillMaxWidth().then(if (active) Modifier.border(1.dp, Color.White.copy(alpha = 0.22f), RoundedCornerShape(12.dp)) else Modifier)
                                    .clickable {
                                        selectSubscriptionProfile(null, profile)
                }.padding(horizontal = 6.dp, vertical = 7.dp),
                                    verticalAlignment = Alignment.CenterVertically) {
                                    Column(Modifier.weight(1f)) {
                                        Text(profile.displayServerTitle(), color = Color.White, style = MaterialTheme.typography.titleSmall, fontWeight = if (active) FontWeight.Bold else FontWeight.Medium)
                                        CompactServerMeta(profile)
                                        if (isConnected && connectedProfileIdentity == profile.identity) Text(activeTunnelLabel.uppercase(),
                                            color = if (isVerified) Color(0xFF72E6A2) else Color(0xFFFFC247), style = MaterialTheme.typography.labelSmall)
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
        modifier = if (appearance.background == 0) modifier else modifier.background(lookBase(appearance.background)).lookWaves(appearance.background),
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
                                                        val parsedSubscription = download?.parsed ?: SubscriptionImportPipeline.parseDetailed(payload, source, SubscriptionRequestIdentity.headers(context),
                                                            SubscriptionRequestIdentity.providerDownloader(context))
                                                        val sourceMetadata = fetched ?: if (parsedSubscription.groups.any { it.type != "xray-config:single" }) {
                                                            VlessSubscriptionClient().metadataFromPayload(payload)
                                                        } else null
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
                            .putInt("provider_sort_$key", sourceMetadata?.providerSortMode ?: providerSortMode(parsedSubscription.metadata["subscriptions-sort-type"]) ?: 0)
                                                            .putString("profile_names_$key", encodeSubscriptionProfileNames(entries))
                                                            .putString("client_counts_$key", download?.counts)
                                                            .putString("client_winner_$key", download?.winner)
                                                                    .putString("groups_$key", SingBoxConfigImporter.encodeGroups(parsedSubscription.groups))
                            .putInt("presentation_schema_$key", SUBSCRIPTION_PRESENTATION_SCHEMA)
                                                                    .putString("runtime_policy_$key", parsedSubscription.runtimePolicy ?: "")
                                                                    .putStringSet("urls", nextSubscriptions.toSet())
                                                                    .putLong("updated_$key", fetched?.fetchedAtEpochMillis ?: System.currentTimeMillis())
                                                                if (subscriptionPrefs.contains("manual_selector_choices_$key")) com.vento.vpn.core.profile.reconcileStoredManualSelectorChoices(
                                                                    subscriptionPrefs.all["manual_selector_choices_$key"], parsedSubscription.groups, newIds
                                                                )?.let { editor.putString("manual_selector_choices_$key", it) }
                                                                if (isGroupedLocalConfig) {
                                                                    editor.putBoolean("local_group_$key", true)
                                                                        .putBoolean("auto_refresh_$key", false)
                                                                }
                                                                writeProviderMetadata(editor, key, sourceMetadata,
                                                                    if (isGroupedLocalConfig) parsedSubscription.groups.first().name else null)
                                                                if (isRemoteSubscription) {
                                                                    if (!subscriptionPrefs.contains("auto_refresh_$key")) editor.putBoolean("auto_refresh_$key", true)
                                                                    recordProviderInterval(subscriptionPrefs, editor, key, fetched?.updateIntervalHours)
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

    sourcePingDialog?.let { snapshot ->
        SourcePingMethodDialog(snapshot, listMethod,
            onDismiss = { sourcePingDialog = null },
            onSave = { method ->
                sourcePingDialog = null
                saveSourcePing(snapshot, method)
            })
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
                            com.vento.vpn.platform.SubscriptionAutoRefresh.applySourceSettings(context.applicationContext, url, enabled, hours, custom)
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
                        if (httpGetTestingFor == url) "HTTP GET: проверка…" else "HTTP GET напрямую (мимо VPN)",
                        subtitle = "Проверяет адрес сервера через физическую сеть; не подтверждает защищённый VPN",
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

    smallerFormat?.let { (url, mode, size) ->
        AlertDialog(onDismissRequest = { smallerFormat = null },
            title = { Text("В новом формате меньше серверов") },
            text = { Text("Получено ${size.second} вместо ${size.first}. Заменить список этой подписки?") },
            confirmButton = { TextButton(onClick = {
                smallerFormat = null
                refreshHomeSubscription(url, mode, approvedSize = size)
            }) { Text("Заменить") } },
            dismissButton = { TextButton(onClick = { smallerFormat = null }) { Text("Оставить прежний") } })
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
                                "profiles_", "provider_order_", "provider_sort_", "presentation_schema_", "presentation_attempt_", "profile_names_", "client_counts_", "client_winner_", "client_mode_", "groups_", "manual_selector_choices_", "runtime_policy_", "updated_", "upload_", "download_",
                                "total_", "expire_", "title_", "description_", "support_", "support_email_", "announce_url_", "webpage_", "renew_",
                                "sub_expire_", "sub_expire_link_", "sub_info_text_", "sub_info_color_",
                                "sub_info_button_text_", "sub_info_button_link_", "device_limit_message_",
                                "provider_interval_hours_", "interval_hours_", "auto_refresh_", "custom_interval_hours_", "launch_attempt_",
                                "local_group_", "initial_ping_pending_", "custom_title_", "selected_profile_", SourcePingMethodPrefs.PREFIX
                            ).forEach { prefix -> editor.remove(prefix + currentDeleteKey) }
                            if (subscriptionPrefs.getString("home_expanded_subscription", null) == deleteUrl) {
                                editor.putString("home_expanded_subscription", nextUrls.firstOrNull())
                            }
                            if (subscriptionPrefs.getString("home_last_selected_subscription", null) == deleteUrl) {
                                editor.remove("home_last_selected_subscription")
                            }
                            editor.putLong("auto_refresh_revision_$currentDeleteKey",com.vento.vpn.platform.SubscriptionAutoRefresh.sourceRevision(subscriptionPrefs,currentDeleteKey)+1L)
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
internal fun ServerSortMenu(mode: Int, compact: Boolean = false, onSort: (Int) -> Unit) {
    val labels = listOf("Как у провайдера", "По имени", "По пингу", "LTE внизу")
    var open by remember { mutableStateOf(false) }
    Box {
        if (compact) {
            Row(Modifier.clip(RoundedCornerShape(8.dp)).clickable(onClickLabel = "Сортировка") { open = true }
                .heightIn(min = 34.dp).padding(horizontal = 6.dp),
                verticalAlignment = Alignment.CenterVertically) {
                Text(labels[mode.coerceIn(0, 3)], color = Accent, style = MaterialTheme.typography.labelSmall)
                Icon(Icons.Default.ArrowDropDown, "Сортировка", modifier = Modifier.size(16.dp))
            }
        } else {
            TextButton(onClick = { open = true }, contentPadding = PaddingValues(horizontal = 4.dp)) {
                Text(labels[mode.coerceIn(0, 3)], color = Accent, style = MaterialTheme.typography.labelSmall)
                Icon(Icons.Default.ArrowDropDown, "Сортировка", modifier = Modifier.size(16.dp))
            }
        }
        DropdownMenu(expanded = open, onDismissRequest = { open = false }, containerColor = Panel) {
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
internal fun HomePingAction(value: String?, checking: Boolean, enabled: Boolean,
    groupMemberMeasurement: Boolean = false, onClick: () -> Unit) {
    val label = pingDisplayLabel(value)
    val main = when { checking -> "…"; value.isNullOrBlank() || value.startsWith("UDP", true) -> "—"; else -> label.substringBefore(" · ") }
    val method = when { checking -> "Проверка"; value.isNullOrBlank() -> "нет замера"; value.startsWith("UDP", true) -> "UDP"; else -> label.substringAfter(" · ", "") }
    Row(
        Modifier.widthIn(min = 60.dp, max = 98.dp).heightIn(min = 40.dp).clip(RoundedCornerShape(6.dp))
            .clickable(enabled = enabled && !checking, onClickLabel = "Проверить пинг: $label", onClick = onClick)
            .padding(horizontal = 3.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(3.dp)
    ) {
        PingQualityBars(value)
        Column(horizontalAlignment = Alignment.End, modifier = Modifier.weight(1f, fill = false)) {
            Text(main, color = if (checking) Accent else if (value == null) Muted else Color.White,
                fontSize = 10.sp, lineHeight = 12.sp, maxLines = 1,
                overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis)
            val methodLabel = if (groupMemberMeasurement && !checking && value?.substringBefore(" ")?.toLongOrNull() != null)
                "мин. $method" else method
            if (methodLabel.isNotEmpty()) Text(methodLabel, color = Muted, fontSize = 9.sp, lineHeight = 11.sp, maxLines = 1)
        }
    }
}

@Composable
private fun HomePingLiveBars() {
    // Static progress glyph; measurement count is the actual feedback.
    PingBarsCanvas(level = 4, activeColor = Color(0xFF35D07F), baseHeight = 5)
}

private data class ImportResult(
    val subscriptions: List<String>,
    val count: Int,
    val profiles: List<VpnProfile>,
    val selectedKey: String?,
    val normalizedSource: String
)

@Composable
internal fun ProfilesHub(modifier: Modifier, onDismiss: () -> Unit, initialAction: String,
    library: LibrarySession, onAutoGroupSelected: (String, PresentedSubscriptionGroup) -> Unit
) {
    val context = LocalContext.current
    val profileUiScope = rememberCoroutineScope()
    var profileSettingsRevision by remember { mutableStateOf(0) }
    var pendingAlertText by remember { mutableStateOf("") }
    var subscriptionAlertFeedback by remember { mutableStateOf("") }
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
    var warningMetadataRevision by remember { mutableStateOf(0) }
    DisposableEffect(subscriptionPrefs) {
        val handler = Handler(Looper.getMainLooper())
        val pendingReload = Runnable { sourceRefreshRequest++ }
        val pendingWarnings = Runnable { warningMetadataRevision++ }
        val listener = android.content.SharedPreferences.OnSharedPreferenceChangeListener { _, key ->
            if (key == null || key == "urls" || key.startsWith("expire_") || key.startsWith("total_") ||
                key.startsWith("upload_") || key.startsWith("download_") || key.startsWith("title_")) {
                handler.removeCallbacks(pendingWarnings)
                handler.postDelayed(pendingWarnings, 120L)
            }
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
            handler.removeCallbacks(pendingWarnings)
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
    var profileSourcePingDialog by remember { mutableStateOf<SourcePingMethodSnapshot?>(null) }
    var pendingDeleteSubscription by remember { mutableStateOf<String?>(null) }
    fun subscriptionProfileIds(url: String): Set<String> =
        subscriptionPrefs.getStringSet("profiles_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)}", emptySet()).orEmpty()
    val pingResults = library.pings
    val catalog = library.catalog
    val subscriptionServerCount = remember(catalog) { catalog?.sources?.values.orEmpty().sumOf { it.connectableCount } }
    var importOpen by rememberSaveable { mutableStateOf(initialAction != "manage") }
    val fieldFocus = remember { androidx.compose.ui.focus.FocusRequester() }
    var focusInput by remember { mutableStateOf(false) }
    fun openInput() {
        importOpen = true
        focusInput = true
    }
    LaunchedEffect(importOpen, focusInput) {
        if (importOpen && focusInput) {
            fieldFocus.requestFocus()
            focusInput = false
        }
    }
    var subscriptionQuery by remember { mutableStateOf("") }
    val subscriptionQueries = remember { androidx.compose.runtime.mutableStateMapOf<String, String>() }
    val profileSort = remember { androidx.compose.runtime.mutableStateMapOf<String, Int>() }
    val orderPrefs = remember { context.getSharedPreferences("vento_home_layout", Context.MODE_PRIVATE) }
    LaunchedEffect(library.selected) { selectedKey = library.selected }
    var warningDays by remember { mutableStateOf(SubscriptionWarningPolicy.days(
        orderPrefs.getInt(SubscriptionWarningPolicy.KEY, SubscriptionWarningPolicy.DEFAULT_DAYS)
    )) }
    var warningMenu by remember { mutableStateOf(false) }
    var warningNow by remember { mutableStateOf(System.currentTimeMillis() / 1000L) }
    LaunchedEffect(Unit) {
        while (true) {
            warningNow = System.currentTimeMillis() / 1000L
            delay(60_000L)
        }
    }
    val subscriptionWarnings = remember(catalog, subscriptions, warningDays, warningMetadataRevision, warningNow) {
        subscriptions.mapNotNull { url ->
            val key = com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)
            val warning = SubscriptionWarningPolicy.evaluate(
                warningNow, subscriptionPrefs.getLong("expire_$key", 0L),
                subscriptionPrefs.getLong("total_$key", 0L), subscriptionPrefs.getLong("upload_$key", 0L),
                subscriptionPrefs.getLong("download_$key", 0L), warningDays
            )
            if (!warning.present) return@mapNotNull null
            val label = subscriptionPrefs.getString("title_$key", null)?.takeIf { it.isNotBlank() }
                ?: catalog?.sources?.get(url)?.title ?: android.net.Uri.parse(url).host ?: "Подписка"
            val details = buildList {
                if (warning.expired) add("срок истёк")
                warning.remainingSeconds?.let { add(remainingSubscriptionTime(it)) }
                if (warning.quotaExhausted) add("трафик закончился")
                else if (warning.quotaLow) add("осталось не более 10% трафика")
            }
            "$label · ${details.joinToString(" · ")}"
        }
    }
    val subscriptionAlertText = subscriptionWarnings.joinToString("\n")
    val notificationPermission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        val requested = pendingAlertText.isNotBlank()
        pendingAlertText = ""
        if (granted && requested && subscriptionAlertText.isNotBlank()) {
            subscriptionAlertFeedback = if (SubscriptionAlertNotifier.post(context, "Vento: подписки требуют внимания", subscriptionAlertText))
                "Уведомление отправлено" else "Уведомления Vento отключены в настройках Android"
        } else if (requested && !granted) subscriptionAlertFeedback = "Разрешение на уведомления не получено"
    }
    val warningScheduler = com.vento.vpn.platform.SubscriptionWarningScheduler
    var autoWarnings by remember { mutableStateOf(warningScheduler.enabled(context)) }
    var warningScheduling by remember { mutableStateOf(false) }
    fun setAutoWarnings(enabled: Boolean) {
        if (warningScheduling) return
        warningScheduling = true
        profileUiScope.launch {
            val accepted = withContext(Dispatchers.IO) { warningScheduler.setEnabled(context,enabled) }
            autoWarnings = warningScheduler.enabled(context)
            warningScheduling = false
            subscriptionAlertFeedback = if (accepted) "" else "Не удалось изменить автоуведомления"
        }
    }
    val autoWarningPermission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        if (granted) setAutoWarnings(true)
        else subscriptionAlertFeedback = "Разрешение на уведомления не получено"
    }
    val standaloneProfiles = catalog?.standalone.orEmpty()
    var input by remember { mutableStateOf("") }
    var loading by remember { mutableStateOf(false) }
    var message by remember { mutableStateOf("") }
    var addMenuExpanded by remember { mutableStateOf(false) }
    val clipboard = LocalClipboardManager.current
    val importScope = rememberCoroutineScope()
    val profileQrScanLauncher = rememberLauncherForActivityResult(ScanContract()) { result ->
        val value = result.contents?.trim().orEmpty()
        if (value.isNotEmpty()) {
            importOpen = true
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
                        importOpen = true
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
    var showExport by remember { mutableStateOf(false) }
    if (showExport) ProfileExportDialog(profiles) { showExport = false }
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
            "export" -> if (profiles.isNotEmpty()) showExport = true
                else Toast.makeText(context, "Нет серверов для экспорта", Toast.LENGTH_SHORT).show()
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
                        openInput()
                    })
                    DropdownMenuItem(text = { Text("Вставить из буфера обмена") }, leadingIcon = { Icon(Icons.Default.ContentPaste, null) }, onClick = {
                        addMenuExpanded = false
                        openInput()
                        input = clipboard.getText()?.text.orEmpty()
                        if (input.isBlank()) Toast.makeText(context, "Буфер обмена пуст", Toast.LENGTH_SHORT).show()
                    })
                    DropdownMenuItem(text = { Text("QR-код") }, leadingIcon = { Icon(Icons.Default.QrCodeScanner, null) }, onClick = {
                        addMenuExpanded = false
                        startProfileQrScan()
                    })
                    DropdownMenuItem(text = { Text("Из файла") }, leadingIcon = { Icon(Icons.Default.UploadFile, null) }, onClick = {
                        addMenuExpanded = false
                        fileImportLauncher.launch(arrayOf("*/*"))
                    })
                    DropdownMenuItem(text = { Text("Ручной ввод") }, leadingIcon = { Icon(Icons.Default.Edit, null) }, onClick = {
                        addMenuExpanded = false
                        openInput()
                    })
                    DropdownMenuItem(text = { Text("Вставить JSON") }, leadingIcon = { Icon(Icons.Default.DataObject, null) }, onClick = {
                        addMenuExpanded = false
                        openInput()
                        input = clipboard.getText()?.text.orEmpty()
                        if (input.isBlank()) Toast.makeText(context, "В буфере обмена нет JSON", Toast.LENGTH_SHORT).show()
                    })
                    DropdownMenuItem(text = { Text("Экспорт JSON") }, leadingIcon = { Icon(Icons.Default.ContentCopy, null) },
                        enabled = profiles.isNotEmpty() && !loading, onClick = {
                        addMenuExpanded = false
                        showExport = true
                    })
                }
            }
        }
        if (subscriptions.isNotEmpty()) {
            Box {
                OutlinedButton(onClick = { warningMenu = true }, modifier = Modifier.fillMaxWidth()) {
                    Icon(Icons.Default.NotificationsActive, null, modifier = Modifier.size(17.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("Порог предупреждения: $warningDays дн.")
                }
                DropdownMenu(expanded = warningMenu, onDismissRequest = { warningMenu = false }) {
                    SubscriptionWarningPolicy.choices.forEach { days ->
                        DropdownMenuItem(text = { Text(if (days == warningDays) "✓ $days дн." else "$days дн.") },
                            onClick = {
                                warningDays = days
                                orderPrefs.edit().putInt(SubscriptionWarningPolicy.KEY, days).apply()
                                warningMenu = false
                                subscriptionAlertFeedback = ""
                            })
                    }
                }
            }
        }
        if (subscriptions.isNotEmpty() || autoWarnings) {
            Row(Modifier.fillMaxWidth().padding(horizontal = 8.dp), verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text("Автоуведомления о подписках")
                    Text("Локальная проверка примерно раз в час, без обновления подписок",
                        style = MaterialTheme.typography.bodySmall)
                }
                Switch(checked = autoWarnings, enabled = !warningScheduling, onCheckedChange = { enabled ->
                    if (enabled && Build.VERSION.SDK_INT >= 33 && !SubscriptionAlertNotifier.canPost(context))
                        autoWarningPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
                    else setAutoWarnings(enabled)
                })
            }
            if (subscriptionWarnings.isEmpty() && subscriptionAlertFeedback.isNotBlank())
                Text(subscriptionAlertFeedback, style = MaterialTheme.typography.bodySmall)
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
                            subscriptionAlertFeedback = ""
                            pendingAlertText = subscriptionAlertText
                            if (Build.VERSION.SDK_INT >= 33 && !SubscriptionAlertNotifier.canPost(context)) {
                                notificationPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
                            } else {
                                pendingAlertText = ""
                                subscriptionAlertFeedback = if (SubscriptionAlertNotifier.post(context, "Vento: подписки требуют внимания", subscriptionAlertText))
                                    "Уведомление отправлено" else "Уведомления Vento отключены в настройках Android"
                            }
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(Icons.Default.NotificationsActive, null, modifier = Modifier.size(17.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Отправить системное уведомление")
                    }
                    if (subscriptionAlertFeedback.isNotBlank()) Text(subscriptionAlertFeedback,
                        color = Color.White, style = MaterialTheme.typography.bodySmall)
                }
            }
        }
        if (importOpen || profiles.isEmpty() && profilesLoaded && subscriptions.isEmpty()) {
            Text("Импорт подписки или профиля", fontWeight = FontWeight.Bold)
        }
        val pingedServerCount = remember(pingResults) { pingResults.values.count { it.firstOrNull()?.isDigit() == true } }
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            StatTile("Серверов подписок", subscriptionServerCount.toString(), Modifier.weight(1f))
            StatTile("Профилей", profiles.size.toString(), Modifier.weight(1f))
            StatTile("С пингом", pingedServerCount.toString(), Modifier.weight(1f))
        }
        PanelCard {
            if (importOpen || profiles.isEmpty() && profilesLoaded && subscriptions.isEmpty()) {
            OutlinedTextField(
                value = input,
                onValueChange = { input = it },
                modifier = Modifier.fillMaxWidth().focusRequester(fieldFocus),
                label = { Text("Ссылка профиля или URL подписки") },
                placeholder = { Text("vless://… · vmess://… · trojan://… · ss://… · hy2://… · tuic://… · https://…") },
                maxLines = 4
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
                                val parsedSubscription = download?.parsed ?: SubscriptionImportPipeline.parseDetailed(payload, normalizedSource, SubscriptionRequestIdentity.headers(context),
                                    SubscriptionRequestIdentity.providerDownloader(context))
                                val sourceMetadata = fetched ?: if (parsedSubscription.groups.any { it.type != "xray-config:single" }) {
                                    VlessSubscriptionClient().metadataFromPayload(payload)
                                } else null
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
                            .putInt("provider_sort_$storedKey", sourceMetadata?.providerSortMode ?: providerSortMode(parsedSubscription.metadata["subscriptions-sort-type"]) ?: 0)
                                            .putString("profile_names_$storedKey", encodeSubscriptionProfileNames(entries))
                                            .putString("client_counts_$storedKey", download?.counts)
                                            .putString("client_winner_$storedKey", download?.winner)
                                            .putString("groups_$storedKey", SingBoxConfigImporter.encodeGroups(parsedSubscription.groups))
                            .putInt("presentation_schema_$storedKey", SUBSCRIPTION_PRESENTATION_SCHEMA)
                                            .putString("runtime_policy_$storedKey", parsedSubscription.runtimePolicy ?: "")
                                            .putStringSet("urls", next.toSet())
                                            .putLong("updated_$storedKey", fetched?.fetchedAtEpochMillis ?: System.currentTimeMillis())
                                        if (subscriptionPrefs.contains("manual_selector_choices_$storedKey")) com.vento.vpn.core.profile.reconcileStoredManualSelectorChoices(
                                            subscriptionPrefs.all["manual_selector_choices_$storedKey"], parsedSubscription.groups, ids
                                        )?.let { editor.putString("manual_selector_choices_$storedKey", it) }
                                        if (isGroupedLocalConfig) {
                                            editor.putBoolean("local_group_$storedKey", true)
                                            editor.putBoolean("auto_refresh_$storedKey", false)
                                        }
                                        writeProviderMetadata(editor, storedKey, sourceMetadata,
                                            if (isGroupedLocalConfig) parsedSubscription.groups.first().name else null)
                                        val subscriptionKey = storedKey
                                        if (isRemoteSubscription) {
                                            if (!subscriptionPrefs.contains("auto_refresh_$subscriptionKey")) editor.putBoolean("auto_refresh_$subscriptionKey", true)
                                            recordProviderInterval(subscriptionPrefs, editor, subscriptionKey, fetched?.updateIntervalHours)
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
                if (subscriptions.isNotEmpty()) TextButton(onClick = { importOpen = false }) { Text("Скрыть ввод") }
            }
            if (message.isNotBlank()) Text(message, color = Muted, style = MaterialTheme.typography.bodySmall)
            if (subscriptions.isNotEmpty()) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("МОИ ПОДПИСКИ", color = Muted, fontWeight = FontWeight.Bold, style = MaterialTheme.typography.labelLarge, modifier = Modifier.weight(1f))
                    Text("${subscriptions.size} источника", color = Accent, style = MaterialTheme.typography.labelSmall)
                }
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(modifier = Modifier.weight(1f), enabled = !loading && (library.manual || subscriptionServerCount > 0),
                        onClick = {
                            if (library.manual) library.cancelPing() else {
                                val ids = catalog?.sources.orEmpty().values.flatMapTo(linkedSetOf()) { it.autoScope.identities }
                                library.ping(ids, null)
                            }
                        }) { Text(if (library.manual) "Стоп" else "Пинг всех") }
                    if (subscriptions.any { it.startsWith("https://", true) }) {
                        OutlinedButton(modifier = Modifier.weight(1f), enabled = !loading && !library.bulkRunning && library.refreshing.isEmpty(),
                            onClick = { library.refreshAll(subscriptions) }) { Text("Обновить все") }
                    }
                }
                LibraryProgress(library)
                if (subscriptions.size > 1) OutlinedTextField(value = subscriptionQuery,
                    onValueChange = { subscriptionQuery = it }, singleLine = true,
                    modifier = Modifier.fillMaxWidth(), placeholder = { Text("Найти подписку") },
                    trailingIcon = { if (subscriptionQuery.isNotBlank()) IconButton(onClick = { subscriptionQuery = "" }) {
                        Icon(Icons.Default.Close, "Сбросить поиск подписок")
                    } })
                val matching = subscriptions.filter { subscriptions.size < 2 || subscriptionQuery.isBlank() ||
                    catalog?.sources?.get(it)?.title?.contains(subscriptionQuery.trim(), true) == true }
                if (matching.isEmpty()) Text("Подписки не найдены", color = Muted)
                matching.forEach { url ->
                    val prepared = catalog?.sources?.get(url) ?: return@forEach
                    val isExpanded = expandedSubscription == url
                    val linkedProfiles = prepared.profiles
                    val sourcePings = library.sourcePings[url].orEmpty()
                    val sourceRunning = library.manual && library.manualSource == url
                    val sourceChecking = library.sourceChecking[url].orEmpty()
                    val subscriptionKey = prepared.key
                    val isRemoteSubscription = url.startsWith("https://", true)
                    val linkedGroups = prepared.groups
                    val showLinkedGroups = linkedGroups.isNotEmpty() && url !in flatProfileUrls
                    val linkedSortMode = profileSort[url] ?: orderPrefs.getInt("sort_$subscriptionKey", prepared.defaultSort)
                    val query = subscriptionQueries[url].orEmpty()
                    val settled = if (linkedSortMode == 2 && sourceChecking.isEmpty()) sourcePings else emptyMap()
                    val allLinkedRows = remember(isExpanded, prepared, showLinkedGroups, linkedSortMode, query, settled) {
                        if (isExpanded) homePreparedRows(prepared, linkedSortMode, !showLinkedGroups, query, settled) else emptyList()
                    }
                    val linkedRows = allLinkedRows
                    var sourceMenu by remember(url) { mutableStateOf(false) }
                    var searchOpen by remember(url) { mutableStateOf(false) }
                    if (intervalMenuFor == url) {
                        val providerHours = subscriptionPrefs.getLong("provider_interval_hours_$subscriptionKey", 0L)
                        SubscriptionAutoRefreshDialog(
                            initialEnabled = subscriptionPrefs.getBoolean("auto_refresh_$subscriptionKey", true),
                            initialHours = subscriptionPrefs.getLong("interval_hours_$subscriptionKey", 6L),
                            initialCustom = subscriptionPrefs.getBoolean("custom_interval_hours_$subscriptionKey", false),
                            providerHours = providerHours,
                            onDismiss = { intervalMenuFor = null },
                            onApply = { enabled, hours, custom ->
                                intervalMenuFor = null
                                profileUiScope.launch {
                                    val result = withContext(Dispatchers.IO) {
                                        runCatching { com.vento.vpn.platform.SubscriptionAutoRefresh.applySourceSettings(context.applicationContext, url, enabled, hours, custom) }
                                    }
                                    profileSettingsRevision++
                                    result.onFailure { message = "Ошибка автообновления: ${it.message ?: "неизвестная ошибка"}" }
                                }
                            }
                        )
                    }
                    Card(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(10.dp),
                        colors = CardDefaults.cardColors(containerColor = ProviderHeaderBackground),
                        border = androidx.compose.foundation.BorderStroke(.5.dp, Color(0xFF3A4658))
                    ) {
                        Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(0.dp)) {
                            Row(Modifier.fillMaxWidth().padding(horizontal = 4.dp, vertical = 3.dp), verticalAlignment = Alignment.CenterVertically) {
                                Row(Modifier.weight(1f).combinedClickable(
                                    onClick = { expandedSubscription = if (isExpanded) null else url },
                                    onLongClick = { if (!loading) pendingDeleteSubscription = url }
                                ).padding(vertical = 5.dp), verticalAlignment = Alignment.CenterVertically) {
                                    Icon(if (isExpanded) Icons.Default.ExpandLess else Icons.Default.ExpandMore, if (isExpanded) "Свернуть серверы" else "Развернуть серверы", tint = Accent, modifier = Modifier.size(19.dp))
                                    Spacer(Modifier.width(5.dp))
                                    Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(1.dp)) {
                                        Text(prepared.title, color = Color.White, fontWeight = FontWeight.SemiBold, style = MaterialTheme.typography.bodyMedium)
                                        Text(if (isExpanded) providerHeaderSubtitle(prepared) else "Серверов: ${prepared.connectableCount}",
                                            color = Muted, style = MaterialTheme.typography.labelSmall, maxLines = 2)
                                    }
                                }
                                SubscriptionToolbarIcon(if (searchOpen) Icons.Default.Close else Icons.Default.Search, "Поиск серверов",
                                    selected = searchOpen, onClick = {
                                        if (!isExpanded) expandedSubscription = url
                                        searchOpen = !searchOpen
                                        if (!searchOpen) subscriptionQueries.remove(url)
                                    })
                                if (isRemoteSubscription) SubscriptionToolbarIcon(Icons.Default.Refresh, "Обновить подписку",
                                    enabled = !loading && !library.bulkRunning && url !in library.refreshing,
                                    running = url in library.refreshing, onClick = { library.refresh(url) })
                                SubscriptionToolbarIcon(if (sourceRunning) Icons.Default.Stop else Icons.Default.Speed,
                                    if (sourceRunning) "Остановить пинг" else "Проверить пинг подписки",
                                    enabled = linkedProfiles.isNotEmpty() && !library.sourcePingSaving && (!library.manual || sourceRunning),
                                    running = sourceRunning,
                                    onClick = { if (sourceRunning) library.cancelPing() else library.ping(prepared.autoScope.identities, url) })
                                Box {
                                    SubscriptionToolbarIcon(Icons.Default.MoreVert, "Настройки подписки", selected = sourceMenu, onClick = { sourceMenu = true })
                                    DropdownMenu(sourceMenu, { sourceMenu = false }, containerColor = Panel) {
                                        if (isRemoteSubscription) {
                                            DropdownMenuItem(text = { Text("Метод пинга") },
                                                leadingIcon = { Icon(Icons.Default.Speed, null) },
                                                enabled = !library.manual && !library.sourcePingSaving,
                                                onClick = { sourceMenu = false
                                                    profileSourcePingDialog = SourcePingMethodPrefs.capture(subscriptionPrefs, url) })
                                            DropdownMenuItem(text = { Text("Автообновление") },
                                                leadingIcon = { Icon(Icons.Default.Autorenew, null) },
                                                onClick = { sourceMenu = false; intervalMenuFor = url })
                                        }
                                        if (linkedGroups.isNotEmpty()) DropdownMenuItem(
                                            text = { Text(if (showLinkedGroups) "Физические узлы" else "Список провайдера") },
                                            onClick = { sourceMenu = false; expandedSubscription = url
                                                flatProfileUrls = if (showLinkedGroups) flatProfileUrls + url else flatProfileUrls - url })
                                        HorizontalDivider()

                                        DropdownMenuItem(text = { Text("Удалить подписку", color = Color(0xFFFF9A9A)) },
                                            leadingIcon = { Icon(Icons.Default.DeleteOutline, null) },
                                            enabled = !loading, onClick = { sourceMenu = false; pendingDeleteSubscription = url })
                                    }
                                }
                            }
                            if (isExpanded) {
                                ProviderSubscriptionInfo(prepared)
                                Column(verticalArrangement = Arrangement.spacedBy(0.dp)) {
                                    if (searchOpen || query.isNotBlank()) OutlinedTextField(
                                        value = query, onValueChange = { subscriptionQueries[url] = it.take(160) },
                                        singleLine = true, modifier = Modifier.fillMaxWidth().padding(horizontal = 8.dp, vertical = 4.dp),
                                        placeholder = { Text("Поиск сервера") },
                                        trailingIcon = { if (query.isNotBlank()) IconButton(onClick = { subscriptionQueries.remove(url) }) {
                                            Icon(Icons.Default.Close, "Очистить поиск")
                                        } })
                                    Row(Modifier.fillMaxWidth().padding(horizontal = 8.dp), verticalAlignment = Alignment.CenterVertically) {
                                        Text(if (query.isNotBlank()) "Найдено: ${linkedRows.size}" else "${prepared.connectableCount} записей",
                                            modifier = Modifier.weight(1f), color = Muted, style = MaterialTheme.typography.labelSmall)
                                        ServerSortMenu(linkedSortMode, compact = true) { mode ->
                                            profileSort[url] = mode
                                            orderPrefs.edit().putInt("sort_$subscriptionKey", mode).apply()
                                        }
                                    }
                                    if (linkedRows.isEmpty() && query.isNotBlank()) {
                                        Text("Нет совпадений", color = Muted)
                                    } else if (linkedProfiles.isEmpty()) {
                                        Text("Серверы пока не загружены. Нажмите «Обновить».", color = Muted, style = MaterialTheme.typography.bodySmall)
                                    } else {
                                        LazyColumn(
                                            modifier = Modifier.fillMaxWidth().heightIn(max = 420.dp),
                                            verticalArrangement = Arrangement.spacedBy(0.dp)
                                        ) {
                                            items(linkedRows, key = { it.key }) { row ->
                                                val chosen = library.publishedRow
                                                val highlighted = chosen?.first == url &&
                                                    (if (showLinkedGroups) chosen?.second == row.key
                                                        else (row as? SubscriptionServerRow.Node)?.profile?.identity == (library.active ?: selectedKey))
                                                val status = if (highlighted) if (library.active != null) {
                                                    if (library.verified) "Подключено" else "Туннель активен"
                                                } else "Выбран" else null
                                                when (row) {
                                                    is SubscriptionServerRow.Auto -> {
                                                        val group = row.presented.group
                                                        val primary = row.presented.primaryMember()
                                                        val members = row.presented.members
                                                        var manualPicker by remember(url, row.key) { mutableStateOf(false) }
                                                        ProviderServerRow(group.name, primary, group, group.description,
                                                            marker = group.isHeader(), selected = highlighted, status = if (group.isUnavailable()) "Не поддерживается" else status,
                                                            enabled = !group.isHeader() && !group.isUnavailable() && (primary != null || row.presented.isManualSelector) && library.pending == null,
                                                            onClick = {
                                                                if (group.isAutomatic()) onAutoGroupSelected(url, row.presented)
                                                                else if (row.presented.isManualSelector) {
                                                                    if (primary == null) manualPicker = true
                                                                    else library.selectManual(url, group.tag, primary.withDisplayName(group.name))
                                                                } else primary?.let { library.select(url, it.withDisplayName(group.name)) }
                                                            }) {
                                                            if (group.isAutomatic() && !group.isUnavailable() && members.isNotEmpty()) {
                                                                val ids = members.map { it.identity }
                                                                HomePingAction(bestGroupMemberPing(ids.map { sourcePings[it] }),
                                                                    ids.any { it in sourceChecking }, !library.manual, groupMemberMeasurement = true) {
                                                                    library.ping(ids.toSet(), url)
                                                                }
                                                            } else if (group.isAutomatic()) ProviderRowChevron()
                                                            else if (row.presented.isManualSelector) {
                                                                ManualSelectorPickerButton(library.pending == null) { manualPicker = true }
                                                                if (primary != null) HomePingAction(sourcePings[primary.identity], primary.identity in sourceChecking, !library.manual) {
                                                                    library.ping(setOf(primary.identity), url)
                                                                }
                                                            } else if (primary != null && !group.isUnavailable()) HomePingAction(sourcePings[primary.identity], primary.identity in sourceChecking, !library.manual) {
                                                                library.ping(setOf(primary.identity), url)
                                                            }
                                                        }
                                                        if (manualPicker) ManualSelectorDialog(row.presented, { manualPicker = false }) { member ->
                                                            manualPicker = false
                                                            library.selectManual(url, group.tag, member.withDisplayName(group.name))
                                                        }
                                                    }
                                                    is SubscriptionServerRow.Node -> {
                                                        val profile = row.profile
                                                        ProviderServerRow(profile.displayServerTitle(), profile, description = profile.description,
                                                            selected = highlighted, status = status, onClick = { library.select(url, profile) }) {
                                                            HomePingAction(sourcePings[profile.identity], profile.identity in sourceChecking, !library.manual) {
                                                                library.ping(setOf(profile.identity), url)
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
                        onClick = { library.select(null, profile) },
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
                                if (selectedKey == key) Text(if (library.active == key) {
                                    if (library.verified) "Подключено" else "Туннель активен"
                                } else "Выбран", color = if (library.active == key && !library.verified) Color(0xFFFFC247) else Color(0xFF62E0CF), style = MaterialTheme.typography.labelSmall)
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
    profileSourcePingDialog?.let { snapshot ->
        SourcePingMethodDialog(snapshot, library.globalPingMethod,
            onDismiss = { profileSourcePingDialog = null },
            onSave = { method ->
                profileSourcePingDialog = null
                library.saveSourcePing(snapshot, method)
            })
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
                                    "profiles_", "provider_order_", "provider_sort_", "presentation_schema_", "presentation_attempt_", "profile_names_", "client_counts_", "client_winner_", "client_mode_", "groups_", "manual_selector_choices_", "runtime_policy_", "updated_", "upload_", "download_",
                                    "total_", "expire_", "title_", "description_", "support_", "support_email_", "announce_url_", "webpage_", "renew_",
                                    "sub_expire_", "sub_expire_link_", "sub_info_text_", "sub_info_color_",
                                    "sub_info_button_text_", "sub_info_button_link_", "device_limit_message_",
                                    "provider_interval_hours_", "interval_hours_", "auto_refresh_", "custom_interval_hours_", "launch_attempt_",
                                    "local_group_", "initial_ping_pending_", "custom_title_", "selected_profile_", SourcePingMethodPrefs.PREFIX
                                ).forEach { prefix -> editor.remove(prefix + key) }
                                if (subscriptionPrefs.getString("home_expanded_subscription", null) == url) {
                                    editor.putString("home_expanded_subscription", next.firstOrNull())
                                }
                                if (subscriptionPrefs.getString("home_last_selected_subscription", null) == url) {
                                    editor.remove("home_last_selected_subscription")
                                }
                                editor.putLong("auto_refresh_revision_$key",com.vento.vpn.platform.SubscriptionAutoRefresh.sourceRevision(subscriptionPrefs,key)+1L)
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

/** Source protocol/transport metadata in the same compact typography in every screen. */
@Composable
internal fun CompactServerMeta(profile: VpnProfile, modifier: Modifier = Modifier) {
    val line = remember(profile.protocol, profile.transportLabel()) { providerProtocolLine(profile) }
    Text(line, modifier = modifier, color = Muted, fontSize = 10.sp, lineHeight = 12.sp,
        maxLines = 1, overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis)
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

private data class LaunchableApp(val packageName: String, val label: String, val unavailableInLauncher: Boolean = false)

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
fun RoutingHub(modifier: Modifier, onApplyVpn: (() -> Unit)? = null) {
    val context = LocalContext.current
    val store = remember { AppRoutingStore(context) }
    var apps by remember(context) { mutableStateOf(emptyList<LaunchableApp>()) }
    var appsLoading by remember(context) { mutableStateOf(true) }
    LaunchedEffect(context) {
        apps = withContext(Dispatchers.IO) { runCatching { loadLaunchableApps(context) }.getOrDefault(emptyList()) }
        appsLoading = false
    }
    var settings by remember { mutableStateOf(AppRoutingSettings()) }
    var savedSettings by remember { mutableStateOf(AppRoutingSettings()) }
    var initialized by remember { mutableStateOf(false) }
    LaunchedEffect(store) {
        settings = withContext(Dispatchers.IO) { store.load() }
        savedSettings = settings
        initialized = true
    }
    if (!initialized) {
        Box(modifier.fillMaxSize(), contentAlignment = Alignment.Center) { CircularProgressIndicator() }
        return
    }
    if (!settings.valid) {
        val resetScope = rememberCoroutineScope()
        var confirmReset by remember { mutableStateOf(false) }
        var resetting by remember { mutableStateOf(false) }
        var resetError by remember { mutableStateOf(false) }
        ScreenColumn(modifier.verticalScroll(rememberScrollState())) {
            Header("Маршрутизация", "Правила требуют проверки")
            PanelCard {
                Text("Сохранённые правила повреждены. VPN не применит их автоматически.", color = Color(0xFFFFB68A))
                if (confirmReset) {
                    Text("Сбросить выбор приложений и CIDR-правила?", color = Muted)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        TextButton(onClick = { confirmReset = false }, enabled = !resetting) { Text("Отмена") }
                        TextButton(onClick = {
                            resetting = true
                            resetScope.launch {
                                val result = withContext(Dispatchers.IO) { runCatching { store.resetInvalid() } }
                                result.onSuccess { settings = it; savedSettings = it }
                                resetError = result.isFailure
                                resetting = false
                            }
                        }, enabled = !resetting) { Text("Сбросить") }
                    }
                } else {
                    TextButton(onClick = { confirmReset = true }) { Text("Сброс правил") }
                }
                if (resetError) Text("Не удалось сохранить настройки. Повторите попытку.", color = Color(0xFFFFB68A))
            }
        }
        return
    }
    var message by remember { mutableStateOf("Правила применяются при следующем подключении VPN.") }
    val writeScope = rememberCoroutineScope()
    var saving by remember { mutableStateOf(false) }
    var saveFailed by remember { mutableStateOf(false) }
    var appSearch by remember { mutableStateOf("") }
    var selectedOnly by rememberSaveable { mutableStateOf(false) }
    var proxyCidrText by remember { mutableStateOf(settings.proxyCidrs.joinToString("\n")) }
    var directCidrText by remember { mutableStateOf(settings.directCidrs.joinToString("\n")) }
    val proxyParsed = remember(proxyCidrText) { runCatching { CidrRouting.parseLines(proxyCidrText) } }
    val directParsed = remember(directCidrText) { runCatching { CidrRouting.parseLines(directCidrText) } }
    val proxyError = proxyParsed.exceptionOrNull()?.message
    val directError = directParsed.exceptionOrNull()?.message
    val draft = if (proxyParsed.isSuccess && directParsed.isSuccess)
        settings.copy(proxyCidrs = proxyParsed.getOrThrow(), directCidrs = directParsed.getOrThrow()) else null
    val dirty = draft != savedSettings
    val complete = draft != null && (draft.mode != AppRoutingMode.INCLUDE || draft.packages.isNotEmpty())
    val unlistedPackages = remember(apps, appsLoading, settings.packages) {
        if (appsLoading) emptySet() else settings.packages - apps.map { it.packageName }.toSet()
    }
    val routingApps = remember(apps, unlistedPackages) {
        // Retain every saved selection in the UI even if Android no longer
        // exposes its launcher entry. Clear it explicitly, never at load time.
        apps + unlistedPackages.sorted().map {
            LaunchableApp(it, "Сохранённое приложение", unavailableInLauncher = true)
        }
    }
    val filteredApps = remember(routingApps, appSearch, selectedOnly, settings.packages) {
        val query = appSearch.trim()
        val visible = if (selectedOnly) routingApps.filter { it.packageName in settings.packages } else routingApps
        if (query.isEmpty()) visible else visible.filter {
            it.label.contains(query, ignoreCase = true) ||
                it.packageName.contains(query, ignoreCase = true)
        }
    }

    fun edit(next: AppRoutingSettings) {
        if (!saving) { settings = next; saveFailed = false }
    }

    fun replaceDraft(current: AppRoutingSettings) {
        settings = current
        savedSettings = current
        proxyCidrText = current.proxyCidrs.joinToString("\n")
        directCidrText = current.directCidrs.joinToString("\n")
    }

    fun saveDraft() {
        val next = draft ?: return
        if (saving || !complete || !dirty) return
        val expected = savedSettings
        saving = true
        saveFailed = false
        writeScope.launch(start = kotlinx.coroutines.CoroutineStart.UNDISPATCHED) {
            val (result, current) = withContext(Dispatchers.IO + kotlinx.coroutines.NonCancellable) {
                val outcome = runCatching { store.replaceIfCurrent(expected, next) }
                outcome to store.load()
            }
            when (result.getOrNull()) {
                true -> {
                    replaceDraft(current)
                    message = if (current == next) "Сохранено. Переподключите VPN, чтобы применить правила."
                        else "Правила изменились. Загружены текущие настройки."
                }
                false -> {
                    replaceDraft(current)
                    message = "Правила изменились. Загружены текущие настройки."
                }
                null -> {
                    if (current != expected) replaceDraft(current)
                    saveFailed = true
                    message = "Не удалось сохранить правила. Повторите попытку."
                }
            }
            saving = false
        }
    }

    fun updateVisibleApps(select: Boolean) {
        val nextPackages = settings.packages.toMutableSet()
        filteredApps.forEach { app ->
            if (select) nextPackages.add(app.packageName) else nextPackages.remove(app.packageName)
        }
        edit(settings.copy(packages = nextPackages))
    }

    ScreenColumn(modifier.verticalScroll(rememberScrollState())) {
        Header("Маршрутизация", "Выберите приложения, трафик которых проходит через VPN")
        PanelCard {
            Text("Режим маршрутизации", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
            Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                FilterChip(
                    selected = settings.mode == AppRoutingMode.ALL,
                    onClick = { edit(settings.copy(mode = AppRoutingMode.ALL)) },
                    enabled = !saving,
                    label = { Text("Все") }
                )
                FilterChip(
                    selected = settings.mode == AppRoutingMode.INCLUDE,
                    onClick = { edit(settings.copy(mode = AppRoutingMode.INCLUDE)) },
                    enabled = !saving,
                    label = { Text("Белый список") }
                )
                FilterChip(
                    selected = settings.mode == AppRoutingMode.EXCLUDE,
                    onClick = { edit(settings.copy(mode = AppRoutingMode.EXCLUDE)) },
                    enabled = !saving,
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
            if (settings.mode == AppRoutingMode.INCLUDE && settings.packages.isEmpty()) {
                Text("Выберите хотя бы одно приложение, чтобы сохранить белый список.", color = Color(0xFFFFB68A))
            }
            if (unlistedPackages.isNotEmpty()) {
                Text("Нет в списке Android: ${unlistedPackages.size}. Если приложение удалено, снимите выбор ниже или установите его снова.", color = Color(0xFFFFB68A), style = MaterialTheme.typography.bodySmall)
            }
            Text("Выбрано: ${settings.packages.size} · найдено приложений: ${apps.size}", color = Accent, style = MaterialTheme.typography.labelMedium)
            Text(proxyError ?: directError ?: if (saving) "Сохранение…" else if (saveFailed) message else if (dirty) "Есть несохранённые изменения." else message, color = Muted, style = MaterialTheme.typography.bodySmall)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = { saveDraft() }, enabled = dirty && complete && !saving) { Text("Сохранить правила") }
                TextButton(onClick = { replaceDraft(savedSettings); saveFailed = false; message = "Изменения отменены." }, enabled = dirty && !saving) { Text("Отмена") }
            }
            if (onApplyVpn != null) ApplyVpnSettingsButton(onApplyVpn,
                enabled = !saving && !dirty && complete)
        }
        PanelCard {
            Text("Маршрутизация по IP / CIDR", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
            Text("Укажите подсети через VPN или напрямую. Поддерживаются IPv4 и IPv6, по одной записи на строку.", color = Muted, style = MaterialTheme.typography.bodySmall)
            OutlinedTextField(
                isError = proxyError != null,
                value = proxyCidrText,
                onValueChange = { raw -> if (!saving) { proxyCidrText = raw; saveFailed = false } },
                enabled = !saving,
                modifier = Modifier.fillMaxWidth(),
                minLines = 2,
                maxLines = 5,
                label = { Text("Подсети через VPN") },
                supportingText = { Text("Например: 10.20.0.0/16 или 2001:db8::/32") }
            )
            OutlinedTextField(
                isError = directError != null,
                value = directCidrText,
                onValueChange = { raw -> if (!saving) { directCidrText = raw; saveFailed = false } },
                enabled = !saving,
                modifier = Modifier.fillMaxWidth(),
                minLines = 2,
                maxLines = 5,
                label = { Text("Подсети напрямую (в обход VPN)") },
                supportingText = { Text("Например: 192.168.0.0/16 или fd00::/8") }
            )
            Text("При совпадении подсетей приоритет у правила «напрямую». Остальной трафик идёт по основному режиму VPN.", color = Muted, style = MaterialTheme.typography.bodySmall)
            Text(proxyError ?: directError ?: message, color = Muted, style = MaterialTheme.typography.bodySmall)
        }
        PanelCard {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Приложения", modifier = Modifier.weight(1f), style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                FilterChip(selectedOnly, { selectedOnly = !selectedOnly }, { Text("Выбранные") })
            }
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
                Text("${filteredApps.size} из ${routingApps.size}", color = Muted, style = MaterialTheme.typography.labelSmall, modifier = Modifier.weight(1f))
                TextButton(onClick = { updateVisibleApps(true) }, enabled = !saving && filteredApps.isNotEmpty()) {
                    Text("Выбрать всё")
                }
                TextButton(onClick = { updateVisibleApps(false) }, enabled = !saving && filteredApps.any { it.packageName in settings.packages }) {
                    Text("Снять выбор")
                }
            }
            if (appsLoading) {
                Text("Загрузка списка приложений…", color = Muted, style = MaterialTheme.typography.bodySmall)
            } else if (routingApps.isEmpty()) {
                Text("Android не вернул список приложений с ярлыками запуска.", color = Muted)
            } else {
                LazyColumn(
                    modifier = Modifier.fillMaxWidth().heightIn(max = 300.dp),
                    verticalArrangement = Arrangement.spacedBy(2.dp)
                ) {
                    items(filteredApps, key = { it.packageName }) { app ->
                        val checked = app.packageName in settings.packages
                        val togglePackage = {
                            edit(settings.copy(packages = if (checked) settings.packages - app.packageName else settings.packages + app.packageName))
                        }
                        Row(
                            modifier = Modifier.fillMaxWidth().clickable(enabled = !saving, onClick = togglePackage).padding(vertical = 5.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                Text(app.label, fontWeight = FontWeight.Medium)
                                Text(app.packageName, color = Muted, style = MaterialTheme.typography.labelSmall)
                                if (app.unavailableInLauncher) Text("Нет в списке Android · снимите отметку для удаления", color = Color(0xFFFFB68A), style = MaterialTheme.typography.labelSmall)
                            }
                            Checkbox(checked = checked, onCheckedChange = { togglePackage() }, enabled = !saving)
                        }
                        Divider(color = Color(0xFF26334A))
                    }
                }
                if (filteredApps.isEmpty() && routingApps.isNotEmpty()) {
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
    onApplyVpn: (() -> Unit)? = null,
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
    val startupSubscriptionPrefs = remember(context) { context.getSharedPreferences("vento_subscriptions",Context.MODE_PRIVATE) }
    var refreshOnLaunch by remember { mutableStateOf(startupSubscriptionPrefs.getBoolean(
        com.vento.vpn.platform.SubscriptionAutoRefresh.LAUNCH_ENABLED,false)) }
    val startupSettingScope = rememberCoroutineScope()
    var launchSettingSaving by remember { mutableStateOf(false) }
    var launchSettingError by remember { mutableStateOf(false) }
    val connectionPrefs = remember(context) {
        context.getSharedPreferences("vento_connection_settings", Context.MODE_PRIVATE)
    }
    
    var protectTransitions by remember { mutableStateOf(TransitionProtection.enabled(context)) }
    var lockdownConfirmed by remember { mutableStateOf(VentoVpnService.systemLockdownConfirmed()) }
    var confirmUnprotectedTransitions by remember { mutableStateOf(false) }
    // Refresh on this settings screen, including after the user returns from
    // Android settings. Never infer lockdown from the local toggle or a cached value.
    LaunchedEffect(context) {
        while (true) {
            lockdownConfirmed = withContext(Dispatchers.IO) { VentoVpnService.systemLockdownConfirmed() }
            delay(2000L)
        }
    }
    var preciseAuto by remember { mutableStateOf(preferredAutoMode(context) == AutoConnectMode.FASTEST) }
    var pingOnImport by remember { mutableStateOf(pingPrefs.getBoolean("ping_on_import", true)) }
    var udpChecks by remember { mutableStateOf(pingPrefs.getBoolean("list_udp_checks", true)) }
    var pingInterval by remember { mutableStateOf(pingPrefs.getInt("list_interval_minutes", 15)) }
    var pingTimeout by remember { mutableStateOf(pingPrefs.getInt("list_timeout_ms", 700)) }
    var muxEnabled by remember { mutableStateOf(connectionPrefs.getBoolean("mux_enabled", false)) }
    var tlsRecordFragmentEnabled by remember {
        mutableStateOf(connectionPrefs.getBoolean("tls_record_fragment_enabled", false))
    }
    var tunMtu by remember { mutableStateOf(connectionPrefs.getInt("tun_mtu", 1500).coerceIn(1280, 9000)) }
    var quicProcessing by remember {
        mutableStateOf(connectionPrefs.getString("quic_processing", "allow") ?: "allow")
    }
    var dnsIpStrategy by remember {
        mutableStateOf(connectionPrefs.getString("dns_ip_strategy", null) ?: "provider")
    }
    BackHandler { onBack() }
    val settingsList = androidx.compose.foundation.lazy.rememberLazyListState()

    val homeLayoutPrefs = remember(context) { context.getSharedPreferences("vento_home_layout", Context.MODE_PRIVATE) }
    var appearance by remember(homeLayoutPrefs) { mutableStateOf(HomeLook.read(homeLayoutPrefs)) }
    fun setLook(next: HomeLook) {
        next.save(homeLayoutPrefs)
        appearance = next
    }
    var showLiveTraffic by remember { mutableStateOf(homeLayoutPrefs.getBoolean("live_traffic", true)) }
    var separateSubscriptionScroll by remember { mutableStateOf(homeLayoutPrefs.getBoolean("separate_subscription_scroll", false)) }
    LazyColumn(
        state = settingsList,
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 18.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        item {
            Row(verticalAlignment = Alignment.CenterVertically) {
                IconButton(onClick = onBack) {
                    Icon(Icons.Default.ArrowBack, contentDescription = "Назад", tint = Color(0xFFE7E4F5))
                }
                Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text(
                        "Настройки",
                        style = MaterialTheme.typography.headlineMedium,
                        fontWeight = FontWeight.Bold
                    )
                }
            }
        }
        item {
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
        item {
            SettingsGroup(title = "ГЛАВНЫЙ ЭКРАН") {
                LookPicker("Тема кнопки VPN", powerThemes, appearance.button - 1) {
                    setLook(appearance.copy(button = it + 1))
                }
                if (appearance.button == 6) WaterStylePicker(homeLayoutPrefs)
                SettingsSwitchRow(
                    title = "Скорость на главной",
                    detail = "Показывать приём и передачу во время подключения. Если счётчики TUN недоступны, показывается трафик приложения.",
                    checked = showLiveTraffic,
                    onCheckedChange = { enabled ->
                        showLiveTraffic = enabled
                        homeLayoutPrefs.edit().putBoolean("live_traffic", enabled).apply()
                    }
                )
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
                LookPicker("Готовая тема", homeLooks.map { "Стиль · $it" }, appearance.preset) { setLook(HomeLook(it, 6 + it, it)) }
                LookPicker("Фон главного экрана", homeLooks.map { "Фон · $it" }, appearance.background) { setLook(appearance.copy(background = it)) }
                LookPicker("Подписки и серверы", listLooks.map { "Список · $it" }, appearance.servers) { setLook(appearance.copy(servers = it)) }
            }
        }
        item {
            SettingsGroup(title = "ЗАЩИТА ПРИ СМЕНЕ VPN") {
                SettingsSwitchRow(
                    title = "Защита при смене сервера",
                    detail = if (protectTransitions)
                        "Смена активного VPN, AUTO и перезапуск требуют подтверждённой блокировки Android. Иначе текущий туннель не прерывается."
                    else "Разрывы между туннелями разрешены: в это время возможен прямой интернет.",
                    icon = Icons.Default.Shield,
                    iconTint = if (protectTransitions) Color(0xFF43D982) else Color(0xFFFFB52E),
                    checked = protectTransitions,
                    onCheckedChange = { enabled ->
                        if (!enabled) confirmUnprotectedTransitions = true
                        else {
                            protectTransitions = true
                            TransitionProtection.setEnabled(context, true)
                        }
                    }
                )
                Text(
                    if (lockdownConfirmed) "Android: постоянный VPN и блокировка подтверждены."
                    else "Android: блокировка без VPN НЕ подтверждена.",
                    color = if (lockdownConfirmed) Color(0xFF43D982) else Color(0xFFFFB52E),
                    style = MaterialTheme.typography.bodySmall
                )
                SettingsActionRow(
                    icon = Icons.Default.VpnKey,
                    title = "Системная блокировка VPN",
                    detail = "В Android включите «Постоянный VPN» и «Блокировать соединения без VPN». Vento не включает их самостоятельно.",
                    onClick = {
                        runCatching { context.startActivity(Intent(android.provider.Settings.ACTION_VPN_SETTINGS)) }
                            .onFailure { Toast.makeText(context, "Откройте настройки VPN в Android", Toast.LENGTH_LONG).show() }
                    }
                )
                Text("Первый ручной запуск и AUTO из выключенного состояния доступны. Без системной блокировки защита при запуске, разрывах и выходе из VPN не гарантирована. Явное отключение VPN разрешено.", color = Muted, style = MaterialTheme.typography.bodySmall)
                if (confirmUnprotectedTransitions) AlertDialog(
                    onDismissRequest = { confirmUnprotectedTransitions = false },
                    title = { Text("Разрешить разрыв VPN?") },
                    text = { Text("Без системной блокировки Android при смене сервера, AUTO и перезапуске приложения могут выйти в интернет напрямую.") },
                    confirmButton = { TextButton(onClick = {
                        protectTransitions = false
                        TransitionProtection.setEnabled(context, false)
                        confirmUnprotectedTransitions = false
                    }) { Text("Разрешить") } },
                    dismissButton = { TextButton(onClick = { confirmUnprotectedTransitions = false }) { Text("Отмена") } }
                )
            }
        }
        item {
            SettingsGroup(title = "РАЗДАЧА VPN") {
                LanSharingPanel()
            }
        }
        item {
            SettingsGroup(title = "MUX И TLS") {
                SettingsSwitchRow(
                    icon = Icons.Default.Hub,
                    iconTint = Color(0xFFFFB52E),
                    title = "MUX · мультиплексирование",
                    detail = "Для VMess, Trojan, Shadowsocks и VLESS без Vision и XHTTP. Включайте только при поддержке сервером.",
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
                    detail = "Для TLS поверх TCP в VLESS, VMess, Trojan и HTTP. Может увеличить задержку.",
                    checked = tlsRecordFragmentEnabled,
                    onCheckedChange = { enabled ->
                        tlsRecordFragmentEnabled = enabled
                        connectionPrefs.edit().putBoolean("tls_record_fragment_enabled", enabled).apply()
                    }
                )
                Text("h2mux · до 4 соединений, минимум 4 потока.", color = Muted, style = MaterialTheme.typography.bodySmall)
            }
        }
        item {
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
                val choices = listOf("IPv4" to "ipv4_only", "IPv6" to "ipv6_only", "Auto" to "provider")
                Text("Предпочтительный IP", fontWeight = FontWeight.SemiBold)
                Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    choices.forEach { (label, value) ->
                        FilterChip(
                            selected = dnsIpStrategy == value,
                            label = { Text(label) },
                            onClick = {
                                dnsIpStrategy = value
                                connectionPrefs.edit().putString("dns_ip_strategy", value.takeUnless { it == "provider" }).apply()
                            }
                        )
                    }
                }
            }
        }
        item {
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
                        valueRange = 1280f..9000f
                    )
                    listOf(1280, 1380, 1420, 1500).chunked(2).forEach { presets ->
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            presets.forEach { mtu ->
                                FilterChip(
                                    modifier = Modifier.weight(1f).semantics { contentDescription = "MTU $mtu" },
                                    selected = tunMtu == mtu,
                                    label = { Text("$mtu") },
                                    onClick = {
                                        tunMtu = mtu
                                        connectionPrefs.edit().putInt("tun_mtu", mtu).apply()
                                    }
                                )
                            }
                        }
                    }
                    Text("MTU интерфейса Android от 1280 до 9000 байт. У WireGuard сохраняется собственный MTU профиля.", color = Muted, style = MaterialTheme.typography.bodySmall)
                }
            }
        }
        item {
            Column {
                Text("Настройки применятся при следующем подключении.", color = Muted, style = MaterialTheme.typography.bodySmall)
                if (onApplyVpn != null) ApplyVpnSettingsButton(onApplyVpn)
            }
        }
        item {
            val pingModes = listOf(
                Triple("proxy_get", "Proxy GET", "HTTPS GET через каждый выбранный сервер при выключенном VPN."),
                Triple("proxy_head", "Proxy HEAD", "HTTPS HEAD через каждый сервер без загрузки тела ответа."),
                Triple("icmp", "ICMP", "Эхо-запрос напрямую через физическую сеть (мимо VPN). Ответ может блокироваться."),
                Triple("tcp", "TCP", "Подключение к порту напрямую (мимо VPN). Для UDP доступен отдельный URLTest.")
            )
            var selectedPingMode by remember { mutableStateOf(pingPrefs.getString("ping_method", "tcp") ?: "tcp") }
            SettingsGroup(title = "ПИНГ СЕРВЕРОВ И ПОДПИСОК") {
                TextButton(onClick = onOpenPing) { Text("Подробная проверка пинга") }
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
        }
        item {
            SettingsGroup(title = "АВТОМАТИЗАЦИЯ") {
                    SettingsSwitchRow(
                        title = "Расширенная проверка AUTO",
                        detail = if (preciseAuto) "До 6 проверок через прокси перед подключением. Поиск может занять больше времени."
                            else "Быстрый режим. До 3 проверок через прокси перед подключением.",
                        checked = preciseAuto,
                        onCheckedChange = {
                            preciseAuto = it
                            pingPrefs.edit().putBoolean("precise_auto", it).apply()
                        }
                    )
                    SettingsSwitchRow(
                        icon = Icons.Default.Speed,
                        iconTint = Color(0xFF43D982),
                        title = "Автопроверка пинга",
                        detail = "До 12 TCP-серверов каждые $pingInterval мин. Только при выключенном VPN; при активном TUN фоновый прямой пинг приостанавливается.",
                        checked = autoPingEnabled,
                        onCheckedChange = { enabled ->
                            autoPingEnabled = enabled
                            pingPrefs.edit().putBoolean("auto_ping_enabled", enabled).apply()
                        }
                    )
                    if (autoPingEnabled) {
                    NumberOptions(listOf(5, 15, 30, 60), pingInterval, "мин") {
                        pingInterval = it
                        pingPrefs.edit().putInt("list_interval_minutes", it).apply()
                    }
                }
                SettingsSwitchRow(title = "Пинг после импорта", detail = "Проверять порты новых серверов при выключенном VPN. При активном VPN автопинг отложен.",
                    checked = pingOnImport, onCheckedChange = {
                        pingOnImport = it
                        pingPrefs.edit().putBoolean("ping_on_import", it).apply()
                    })
                SettingsSwitchRow(title = "URLTest для UDP", detail = "При ручной проверке списка тестировать UDP через ядро, когда VPN выключен.",
                    checked = udpChecks, onCheckedChange = {
                        udpChecks = it
                        pingPrefs.edit().putBoolean("list_udp_checks", it).apply()
                    })
                Text("Тайм-аут TCP в списках", fontWeight = FontWeight.SemiBold)
                NumberOptions(listOf(500, 700, 1500, 3000), pingTimeout, "мс") {
                    pingTimeout = it
                    pingPrefs.edit().putInt("list_timeout_ms", it).apply()
                }
                }
        }
        item {
            SettingsGroup(title = "ПРОФИЛИ И ПОДПИСКИ") {
                SettingsSwitchRow(
                    title = "Обновлять при запуске",
                    detail = when {
                        launchSettingSaving -> "Сохраняется…"
                        launchSettingError -> "Не удалось сохранить настройку. Повторите."
                        else -> "Фоновое обновление включённых подписок при новом запуске. Не чаще 15 минут; плановое обновление не дублируется."
                    },
                    checked = refreshOnLaunch,
                    enabled = !launchSettingSaving,
                    onCheckedChange = { enabled ->
                        if (!launchSettingSaving) {
                            launchSettingSaving = true
                            launchSettingError = false
                            startupSettingScope.launch {
                                val accepted = withContext(Dispatchers.IO + kotlinx.coroutines.NonCancellable) {
                                    runCatching { com.vento.vpn.platform.SubscriptionAutoRefresh.setLaunchEnabled(context.applicationContext,enabled) }
                                        .getOrDefault(false)
                                }
                                refreshOnLaunch = startupSubscriptionPrefs.getBoolean(
                                    com.vento.vpn.platform.SubscriptionAutoRefresh.LAUNCH_ENABLED,false)
                                launchSettingError = !accepted
                                launchSettingSaving = false
                            }
                        }
                    }
                )
                SettingsActionRow(
                    icon = Icons.Default.Folder,
                    title = "Профили и подписки",
                    detail = "Импорт, обновление и управление серверами",
                    onClick = onOpenProfiles
                )
            }
        }
        item {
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
        item {
            SettingsGroup(title = "ОБЩИЕ ПАРАМЕТРЫ") {
                SettingRow("VPN-интерфейс", "Android VPNService · TUN")
                SettingRow("Ядро", "sing-box-lx 1.14.7-lx.48")
                SettingsActionRow(title = "Системные настройки VPN", detail = "Постоянный VPN и параметры Android",
                    icon = Icons.Default.VpnKey, onClick = {
                        runCatching { context.startActivity(Intent(android.provider.Settings.ACTION_VPN_SETTINGS)) }
                            .onFailure { Toast.makeText(context, "Откройте настройки VPN в Android", Toast.LENGTH_SHORT).show() }
                    })
                var confirmReset by remember { mutableStateOf(false) }
                SettingsActionRow(title = "Сбросить параметры подключения", detail = "MTU, IP, QUIC, MUX и TLS",
                    icon = Icons.Default.RestartAlt, onClick = { confirmReset = true })
                if (confirmReset) AlertDialog(
                    onDismissRequest = { confirmReset = false },
                    title = { Text("Вернуть стандартные параметры?") },
                    text = { Text("Профили, подписки и маршруты приложений сохранятся.") },
                    confirmButton = { TextButton(onClick = {
                        connectionPrefs.edit().remove("mux_enabled").remove("tls_record_fragment_enabled")
                            .remove("tun_mtu").remove("quic_processing").remove("dns_ip_strategy").apply()
                        muxEnabled = false
                        tlsRecordFragmentEnabled = false
                        tunMtu = 1500
                        quicProcessing = "allow"
                        dnsIpStrategy = "provider"
                        confirmReset = false
                    }) { Text("Сбросить") } },
                    dismissButton = { TextButton(onClick = { confirmReset = false }) { Text("Отмена") } }
                )
            }
        }
    }
}

@Composable
private fun NumberOptions(values: List<Int>, selected: Int, units: String, onChange: (Int) -> Unit) {
    Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        values.forEach { n -> FilterChip(selected == n, onClick = { onChange(n) }, label = { Text("$n $units") }) }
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
    iconTint: Color = Accent,
    enabled: Boolean = true
) {
    Row(
        modifier = Modifier.fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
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
        // Keep the actual Material switch interactive and labelled. The old
        // full-row toggle relied on a passive nested switch and the wrapped
        // row's centre tap did not dispatch on the small emulator viewport.
        Switch(
            checked = checked,
            onCheckedChange = onCheckedChange,
            enabled = enabled,
            modifier = Modifier.semantics { contentDescription = title }
        )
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

    ScreenColumn(modifier.verticalScroll(rememberScrollState())) {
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


@Composable
private fun ApplyVpnSettingsButton(apply: () -> Unit, enabled: Boolean = true) {
    var confirm by remember { mutableStateOf(false) }
    OutlinedButton(onClick = { confirm = true }, enabled = enabled, modifier = Modifier.fillMaxWidth()) {
        Text("Применить и переподключиться")
    }
    if (confirm) AlertDialog(
        onDismissRequest = { confirm = false },
        title = { Text("Переподключить VPN?") },
        text = { Text("Сохранённые сетевые настройки и маршруты применятся к текущему серверу. Во время перезапуска туннеля связь через VPN прервётся.") },
        confirmButton = { TextButton(enabled = enabled, onClick = { confirm = false; apply() }) { Text("Переподключить") } },
        dismissButton = { TextButton(onClick = { confirm = false }) { Text("Отмена") } }
    )
}

private class NetworkLists(
    val all: List<SubscriptionServerRow>,
    val regular: List<SubscriptionServerRow>,
    val mobile: List<SubscriptionServerRow>
) {
    val mixed get() = regular.isNotEmpty() && mobile.isNotEmpty()
    fun visible(mode: Int) = when {
        !mixed -> all
        mode == 1 -> regular
        mode == 2 -> mobile
        else -> all
    }
}

private fun networkLists(source: HomePreparedSource, rows: List<SubscriptionServerRow>, flat: Boolean): NetworkLists {
    val (mobile, regular) = rows.filterNot { it.isSectionMarker() }.partition { source.mobile(it, flat) }
    return NetworkLists(rows, regular, mobile)
}

@Composable
private fun NetworkChoices(rows: NetworkLists, mode: Int, choose: (Int) -> Unit) {
    if (!rows.mixed) return
    Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        listOf("Все", "Обычные · ${rows.regular.size}", "LTE · ${rows.mobile.size}").forEachIndexed { index, label ->
            FilterChip(mode == index, { choose(index) }, { Text(label) })
        }
    }
}
