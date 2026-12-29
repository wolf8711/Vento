package com.vento.vpn.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.os.PersistableBundle
import android.net.Uri
import android.widget.Toast
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ChevronRight
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Email
import androidx.compose.material.icons.filled.Link
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.vento.vpn.core.profile.*

internal val ProviderRowBackground = Color(0xFF101B2D)
internal val ProviderHeaderBackground = Color(0xFF121D31)
private val ProviderLine = Color(0xFF454950)
private val ProviderMuted = Color(0xFFA9B9CB)
private val ProviderSelected = Color(0xFF9DADC1)
private val ProviderAccent = Color(0xFFA7B0FE)

internal fun providerHeaderSubtitle(source: HomePreparedSource): String {
    val date = source.updatedLabel
    if (!source.url.startsWith("https://", true)) return "Импортировано: $date"
    val interval = source.long("interval_hours") ?: 6L
    return "$date · Авто: " + if (source.boolean("auto_refresh", true)) "$interval ч" else "выкл"
}

/** Uniform lightweight two-line row. Provider descriptions are retained and revealed by long press. */
@Composable
internal fun ProviderServerRow(
    title: String,
    profile: VpnProfile?,
    group: SingBoxConfigImporter.Group? = null,
    description: String? = null,
    marker: Boolean = false,
    selected: Boolean = false,
    enabled: Boolean = true,
    look: Int = 0,
    status: String? = null,
    sourceLabel: String? = null,
    onClick: () -> Unit = {},
    trailing: @Composable RowScope.() -> Unit = {}
) {
    val parts = remember(title) { providerTitleParts(title) }
    val caption = description?.takeIf { it.isNotBlank() && it != title }
    var details by remember(title, caption) { mutableStateOf(false) }
    val tint = when (look) {
        0 -> ProviderSelected
        3, 7 -> Color(0xFF72E6A2)
        else -> lookTint(look)
    }
    val shape = RoundedCornerShape(if (look == 0) 5.dp else 9.dp)
    val tiles = look == 1 || look == 3 || look == 5 || look == 6
    val base = if (look == 0) ProviderRowBackground else lookBase(look)
    Column(Modifier.fillMaxWidth()
        .then(if (tiles) Modifier.padding(horizontal = 4.dp, vertical = 2.dp) else Modifier)
        .background(if (selected && look == 0) ProviderSelected.copy(alpha = .12f) else base,
            if (tiles) shape else androidx.compose.ui.graphics.RectangleShape)
        .then(if (selected && look != 0) Modifier.background(tint.copy(alpha = .10f), shape) else Modifier)) {
        val contentModifier = if (marker) Modifier else Modifier.combinedClickable(
            enabled = enabled, onClick = onClick,
            onLongClickLabel = if (caption != null) "Описание сервера" else null,
            onLongClick = if (caption != null) ({ details = !details }) else null
        )
        Row(
            Modifier.fillMaxWidth().then(contentModifier)
                .then(if (selected) Modifier.border(1.dp, tint.copy(alpha = if (look == 0) .37f else .68f), shape) else Modifier)
                .heightIn(min = if (marker) 32.dp else 49.dp)
                .padding(start = 9.dp, end = 7.dp, top = 5.dp, bottom = 5.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            if (parts.flag != null) {
                Text(parts.flag, fontSize = 21.sp, modifier = Modifier.width(30.dp), maxLines = 1)
            } else if (!marker) Spacer(Modifier.width(30.dp))
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(parts.title, color = if (marker) ProviderMuted else Color.White,
                    style = if (marker) MaterialTheme.typography.labelMedium else MaterialTheme.typography.bodyMedium,
                    fontWeight = if (selected || marker) FontWeight.SemiBold else FontWeight.Medium)
                if (!marker && (profile != null || group != null)) {
                    val line = remember(profile?.protocol, profile?.transportLabel(), group, caption) {
                        providerRowSubtitle(profile, group, caption)
                    }
                    val chip = look == 2 || look == 6
                    val ink = when {
                        chip -> protocolInk(line)
                        look == 1 || look == 3 -> lookTint(look)
                        else -> ProviderMuted
                    }
                    // An unsupported publication must show its status even if its
                    // protocol/source/description line is truncated by the layout.
                    val disabledPublication = group?.isUnavailable() == true
                    val unverified = status == "Туннель активен"
                    val subtitle = listOfNotNull(line.takeIf { it.isNotBlank() }, sourceLabel,
                        status.takeUnless { disabledPublication || unverified }).joinToString(" · ")
                    if (subtitle.isNotBlank()) Text(subtitle, color = ink,
                        modifier = if (chip) Modifier.background(ink.copy(alpha = .13f), RoundedCornerShape(5.dp)).padding(horizontal = 5.dp, vertical = 1.dp) else Modifier,
                        fontSize = 10.sp, lineHeight = 12.sp,
                        maxLines = 1, overflow = TextOverflow.Ellipsis)
                    if (unverified) Text("Туннель активен · HTTPS не подтверждён", color = Color(0xFFFFC247),
                        fontSize = 10.sp, lineHeight = 12.sp)
                    if (disabledPublication) Text("Не поддерживается", color = Color(0xFFFFBD80),
                        fontSize = 10.sp, lineHeight = 12.sp)
                }
                if (marker || details) caption?.let { Text(it, color = ProviderMuted, style = MaterialTheme.typography.labelSmall) }
            }
            if (selected && !marker && look != 0) {
                Text("✓", color = tint, modifier = Modifier.padding(horizontal = 3.dp))
            }
            if (!marker) trailing()
        }
        if (!tiles) HorizontalDivider(color = ProviderLine.copy(alpha = .7f), thickness = .5.dp)
    }
}

@Composable
internal fun ProviderRowChevron() {
    Icon(Icons.Default.ChevronRight, null, tint = ProviderMuted, modifier = Modifier.size(16.dp))
}

/** The subscription header shows data from this source, not a locally generated announcement. */
@Composable
internal fun ProviderSubscriptionInfo(source: HomePreparedSource) {
    val context = LocalContext.current
    fun open(value: String?) {
        val url = value?.takeIf { it.startsWith("https://", true) || it.startsWith("http://", true) } ?: return
        runCatching { context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url))) }
            .onFailure { Toast.makeText(context, "Не удалось открыть ссылку провайдера", Toast.LENGTH_SHORT).show() }
    }
    val total = source.long("total")
    val hasTraffic = total != null || source.long("upload") != null || source.long("download") != null
    val expiry = source.long("expire")?.takeIf { it > 0L }
    val remaining = expiry?.minus(System.currentTimeMillis() / 1000L)
    val expireNotice = source.boolean("sub_expire") && remaining != null && remaining <= 3L * 86400L
    val subInfo = source.string("sub_info_text")?.takeIf { it.isNotBlank() && it != "0" }
    val announcement = source.string("description")?.takeIf { it.isNotBlank() && it != subInfo }
    val announceUrl = source.string("announce_url")
    val deviceNotice = source.string("device_limit_message")?.takeIf { it.isNotBlank() }
    val infoColor = when (source.string("sub_info_color")) {
        "red" -> Color(0xFFFF9C9C)
        "green" -> Color(0xFF85D9A9)
        else -> Color.White
    }
    val support = source.string("support") ?: source.string("webpage")
    val supportEmail = safeProviderSupportEmail(source.string("support_email"))
    val renewal = source.string("sub_expire_link") ?: source.string("renew") ?: source.string("webpage")
    if (hasTraffic || expiry != null || support != null || supportEmail != null) {
        Row(Modifier.fillMaxWidth().padding(horizontal = 8.dp, vertical = 4.dp),
            verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            if (hasTraffic) {
                Box(Modifier.weight(1f).heightIn(min = 20.dp)
                    .border(.8.dp, ProviderAccent.copy(alpha = .7f), RoundedCornerShape(6.dp)),
                    contentAlignment = Alignment.Center) {
                    if (total != null && total > 0L) {
                        val portion = (source.usedBytes.toDouble() / total).toFloat().coerceIn(0f, 1f)
                        Box(Modifier.fillMaxWidth(portion).height(18.dp).align(Alignment.CenterStart)
                            .background(ProviderAccent.copy(alpha = .25f), RoundedCornerShape(6.dp)))
                    }
                    Text(source.trafficLabel, color = Color.White, fontSize = 10.sp, maxLines = 1,
                        overflow = TextOverflow.Ellipsis, modifier = Modifier.padding(horizontal = 4.dp, vertical = 2.dp))
                }
            } else Spacer(Modifier.weight(1f))
            expiry?.let { Text("До: ${source.expiryLabel}", color = if (remaining != null && remaining <= 0L) Color(0xFFFF9C9C) else ProviderMuted,
                fontSize = 10.sp, maxLines = 1) }
            supportEmail?.let { email ->
                SubscriptionToolbarIcon(Icons.Default.Email, "Скопировать email поддержки: $email", onClick = {
                    val clip = ClipData.newPlainText("Email поддержки", email)
                    clip.description.extras = PersistableBundle().apply {
                        putBoolean("android.content.extra.IS_SENSITIVE", true)
                    }
                    val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                    if (clipboard != null) {
                        clipboard.setPrimaryClip(clip)
                        Toast.makeText(context, "Email поддержки скопирован", Toast.LENGTH_SHORT).show()
                    }
                })
            }
            if (support != null) SubscriptionToolbarIcon(Icons.Default.Link, "Ссылка провайдера", onClick = { open(support) })
        }
    }
    if (expireNotice || subInfo != null || announcement != null || announceUrl != null || deviceNotice != null) {
        Column(Modifier.fillMaxWidth().background(Color(0xFF17243A))
            .padding(horizontal = 10.dp, vertical = 7.dp),
            horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(3.dp)) {
            if (expireNotice) {
                val text = if (remaining!! <= 0L) "Подписка закончилась!" else "Подписка заканчивается через ${(remaining + 86399L) / 86400L} дн."
                Text(text, color = Color(0xFFFF9C9C), style = MaterialTheme.typography.labelSmall, textAlign = TextAlign.Center)
                if (renewal != null) TextButton(onClick = { open(renewal) }, contentPadding = PaddingValues(4.dp)) { Text("Продлить") }
            } else if (subInfo != null) {
                Text(subInfo, color = infoColor, style = MaterialTheme.typography.labelSmall, textAlign = TextAlign.Center,
                    modifier = Modifier.fillMaxWidth())
                val button = source.string("sub_info_button_text")
                val link = source.string("sub_info_button_link")
                if (!button.isNullOrBlank() && !link.isNullOrBlank()) TextButton(onClick = { open(link) }, contentPadding = PaddingValues(4.dp)) { Text(button) }
            }
            announcement?.let { Text(it, color = Color.White, style = MaterialTheme.typography.labelSmall,
                textAlign = TextAlign.Center, modifier = Modifier.fillMaxWidth()) }
            announceUrl?.let { url ->
                TextButton(onClick = {
                    val clip = ClipData.newPlainText("Объявление провайдера", url)
                    clip.description.extras = PersistableBundle().apply {
                        putBoolean("android.content.extra.IS_SENSITIVE", true)
                    }
                    val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                    if (clipboard != null) {
                        clipboard.setPrimaryClip(clip)
                        Toast.makeText(context, "Ссылка скопирована", Toast.LENGTH_SHORT).show()
                    }
                }, contentPadding = PaddingValues(4.dp)) { Text("Скопировать ссылку объявления") }
            }
            deviceNotice?.let { Text(it, color = Color(0xFFFF9C9C), style = MaterialTheme.typography.labelSmall,
                textAlign = TextAlign.Center, modifier = Modifier.fillMaxWidth()) }
        }
    }
    HorizontalDivider(color = ProviderLine, thickness = .5.dp)
}
