package com.vento.vpn.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.vento.vpn.core.profile.*

/** Compact source-local member picker; a removed choice is never preselected. */
@Composable
internal fun ManualSelectorDialog(
    presented: PresentedSubscriptionGroup,
    onDismiss: () -> Unit,
    onConfirm: (VpnProfile) -> Unit
) {
    val members = presented.members
    var selection by remember(presented.group.tag, presented.manualChoice, members) {
        mutableStateOf(presented.primaryMember()?.identity)
    }
    val member = members.singleOrNull { it.identity == selection }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(presented.group.name) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                if (presented.manualChoice == ManualSelectorChoices.Decision.Pending)
                    Text("Выбранный сервер изменился. Подтвердите новый выбор.",
                        style = MaterialTheme.typography.bodySmall)
                LazyColumn(Modifier.fillMaxWidth().heightIn(max = 300.dp)) {
                    items(members, key = { it.identity }) { candidate ->
                        Row(Modifier.fillMaxWidth().clickable { selection = candidate.identity }
                            .padding(vertical = 5.dp), verticalAlignment = Alignment.CenterVertically) {
                            RadioButton(selected = candidate.identity == selection,
                                onClick = { selection = candidate.identity })
                            Column(Modifier.weight(1f)) {
                                Text(candidate.name.ifBlank { candidate.server }, style = MaterialTheme.typography.bodyMedium)
                                Text(providerProtocolLine(candidate), style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            TextButton(enabled = presented.isManualSelector && member != null, onClick = {
                member?.let(onConfirm)
            }) { Text("Выбрать и подключить") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Отмена") } }
    )
}

@Composable
internal fun ManualSelectorPickerButton(enabled: Boolean, onClick: () -> Unit) {
    IconButton(onClick = onClick, enabled = enabled, modifier = Modifier.size(32.dp)) {
        Icon(Icons.Default.ExpandMore, "Выбрать сервер группы", modifier = Modifier.size(20.dp))
    }
}
