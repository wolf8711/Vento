package com.vento.vpn.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ChevronRight
import androidx.compose.material.icons.filled.HourglassEmpty
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp

/** Compact visual icons; IconButton retains its accessibility semantics and ripple. */
@Composable
internal fun SubscriptionToolbarIcon(
    icon: ImageVector,
    description: String,
    enabled: Boolean = true,
    selected: Boolean = false,
    running: Boolean = false,
    onClick: () -> Unit
) {
    val color = if (selected || running) MaterialTheme.colorScheme.primary
        else MaterialTheme.colorScheme.onSurfaceVariant
    IconButton(
        onClick = onClick,
        enabled = enabled,
        modifier = Modifier.size(38.dp).semantics { contentDescription = description },
        colors = IconButtonDefaults.iconButtonColors(
            contentColor = color,
            disabledContentColor = color.copy(alpha = 0.38f)
        )
    ) {
        if (running) Icon(Icons.Default.HourglassEmpty, contentDescription = null, tint = color, modifier = Modifier.size(18.dp))
        else Icon(icon, contentDescription = null, modifier = Modifier.size(19.dp))
    }
}

@Composable
internal fun SubscriptionChoiceRow(
    title: String,
    selected: Boolean,
    enabled: Boolean = true,
    subtitle: String? = null,
    onClick: () -> Unit
) {
    val shape = RoundedCornerShape(10.dp)
    Row(
        Modifier.fillMaxWidth().clip(shape)
            .background(if (selected) MaterialTheme.colorScheme.primary.copy(alpha = 0.10f) else Color.Transparent)
            .selectable(selected = selected, enabled = enabled, role = Role.RadioButton, onClick = onClick)
            .heightIn(min = 40.dp).padding(horizontal = 10.dp, vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        RadioButton(selected = selected, onClick = null, enabled = enabled, modifier = Modifier.size(20.dp))
        Spacer(Modifier.width(10.dp))
        Column(Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.bodyMedium,
                color = if (enabled) MaterialTheme.colorScheme.onSurface else MaterialTheme.colorScheme.onSurfaceVariant,
                fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal)
            subtitle?.let {
                Text(it, color = MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.labelSmall)
            }
        }
    }
}

@Composable
internal fun SubscriptionDiagnosticAction(
    icon: ImageVector,
    title: String,
    subtitle: String? = null,
    enabled: Boolean = true,
    onClick: () -> Unit
) {
    val color = if (enabled) MaterialTheme.colorScheme.onSurface else MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.55f)
    Row(
        Modifier.fillMaxWidth().clip(RoundedCornerShape(10.dp))
            .clickable(enabled = enabled, onClick = onClick)
            .heightIn(min = 44.dp).padding(horizontal = 6.dp, vertical = 7.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Icon(icon, contentDescription = null, tint = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.size(20.dp))
        Spacer(Modifier.width(10.dp))
        Column(Modifier.weight(1f)) {
            Text(title, color = color, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
            subtitle?.let { Text(it, color = MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.labelSmall) }
        }
        Icon(Icons.Default.ChevronRight, contentDescription = null, tint = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.size(16.dp))
    }
}

@Composable
internal fun SubscriptionFormatDialog(
    options: List<Pair<String, String>>,
    currentMode: String,
    updating: Boolean,
    onDismiss: () -> Unit,
    onApply: (String) -> Unit
) {
    var selected by remember(currentMode) { mutableStateOf(currentMode) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Формат подписки") },
        text = {
            Column(
                Modifier.heightIn(max = 360.dp).verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(3.dp)
            ) {
                Text("Во всех режимах провайдер видит Vento. Авто сравнивает доступные форматы и сохраняет полный список; прежние серверы не теряются при неполном ответе.",
                    color = MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.bodySmall)
                Spacer(Modifier.height(6.dp))
                Text("Автоматически", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.primary)
                options.take(1).forEach { (label, value) ->
                    SubscriptionChoiceRow(label, selected == value,
                        subtitle = "До четырёх форматов под именем Vento",
                        enabled = !updating,
                        onClick = { selected = value })
                }
                HorizontalDivider(Modifier.padding(vertical = 5.dp))
                Text("Ручной выбор", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.primary)
                options.drop(1).forEach { (label, value) ->
                    SubscriptionChoiceRow(label, selected == value, enabled = !updating, onClick = { selected = value })
                }
            }
        },
        confirmButton = {
            TextButton(onClick = { onApply(selected) }, enabled = !updating) {
                Text(if (selected == currentMode) "Обновить" else "Применить")
            }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Закрыть") } }
    )
}

@Composable
internal fun SubscriptionAutoRefreshDialog(
    initialEnabled: Boolean,
    initialHours: Long,
    initialCustom: Boolean,
    providerHours: Long,
    onDismiss: () -> Unit,
    onApply: (Boolean, Long, Boolean) -> Unit
) {
    val initialChoice = initialHours.takeIf { initialCustom }
    var enabled by remember(initialEnabled) { mutableStateOf(initialEnabled) }
    var choice by remember(initialChoice) { mutableStateOf(initialChoice) }
    val defaultHours = if (providerHours > 0) providerHours else 6L
    val manualHours = (listOf(1L, 3L, 6L, 12L, 24L) + listOfNotNull(initialChoice)).distinct().sorted()
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Автообновление") },
        text = {
            Column(
                Modifier.heightIn(max = 340.dp).verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(3.dp)
            ) {
                Row(Modifier.fillMaxWidth().clip(RoundedCornerShape(10.dp))
                    .toggleable(value = enabled, role = Role.Switch, onValueChange = { enabled = it })
                    .padding(horizontal = 8.dp, vertical = 4.dp),
                    verticalAlignment = Alignment.CenterVertically) {
                    Text("Включено", modifier = Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium)
                    Switch(checked = enabled, onCheckedChange = null)
                }
                HorizontalDivider(Modifier.padding(vertical = 4.dp))
                Text("Интервал", color = MaterialTheme.colorScheme.primary, style = MaterialTheme.typography.labelMedium)
                SubscriptionChoiceRow(
                    title = if (providerHours > 0) "Как у провайдера · $providerHours ч" else "По умолчанию · $defaultHours ч",
                    selected = choice == null,
                    enabled = enabled,
                    onClick = { choice = null }
                )
                manualHours.forEach { hours ->
                    SubscriptionChoiceRow("Каждые $hours ч", choice == hours,
                        enabled = enabled, onClick = { choice = hours })
                }
            }
        },
        confirmButton = {
            TextButton(
                enabled = enabled != initialEnabled || choice != initialChoice,
                onClick = { onApply(enabled, choice ?: defaultHours, choice != null) }
            ) { Text("Сохранить") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Отмена") } }
    )
}
