// SPDX-License-Identifier: GPL-3.0-or-later
// Author: TheTechGuy69

package io.github.thetechguy69.unixnu.ui

import androidx.compose.animation.Crossfade
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.heightIn
import androidx.compose.ui.graphics.Color
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.InsertDriveFile
import androidx.compose.material.icons.filled.Archive
import androidx.compose.material.icons.filled.BugReport
import androidx.compose.material.icons.filled.Download
import androidx.compose.material.icons.filled.Folder
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Link
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Share
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Storage
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import io.github.thetechguy69.unixnu.data.DEFAULT_PARTITION
import io.github.thetechguy69.unixnu.data.ScannerClient
import io.github.thetechguy69.unixnu.data.UserSettings
import io.github.thetechguy69.unixnu.model.ApfsEntry
import io.github.thetechguy69.unixnu.model.PartitionInfo
import java.util.Locale

enum class NavTab(val label: String, val icon: ImageVector) {
    Files("Files", Icons.Default.Folder),
    Info("Info", Icons.Default.Storage),
    Settings("Settings", Icons.Default.Settings),
    About("About", Icons.Default.Info),
}

@Composable
fun RootMissingScreen(
    detail: String,
    isChecking: Boolean,
    onRetry: () -> Unit,
) {
    Surface(modifier = Modifier.fillMaxSize()) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(24.dp),
            verticalArrangement = Arrangement.Center,
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Icon(
                imageVector = Icons.Default.Lock,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.error,
                modifier = Modifier.size(64.dp),
            )
            Spacer(modifier = Modifier.height(16.dp))
            Text(
                text = "Root Access Required",
                style = MaterialTheme.typography.headlineSmall,
                fontWeight = FontWeight.Bold,
            )
            Spacer(modifier = Modifier.height(8.dp))
            Text(
                text = "UniXNU File Explorer runs its UI as an unprivileged app and invokes the read-only scanner via `su -c` (KernelSU) to read /dev/block/by-name/unixnu.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(modifier = Modifier.height(16.dp))
            Card(
                colors = CardDefaults.cardColors(
                    containerColor = MaterialTheme.colorScheme.errorContainer,
                ),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(
                    text = detail,
                    modifier = Modifier.padding(14.dp),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onErrorContainer,
                    fontFamily = FontFamily.Monospace,
                )
            }
            Spacer(modifier = Modifier.height(20.dp))
            Button(
                onClick = onRetry,
                enabled = !isChecking,
            ) {
                if (isChecking) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(18.dp),
                        strokeWidth = 2.dp,
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                }
                Text("Retry Root Check")
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun FilesTab(
    uiState: MainUiState,
    showHidden: Boolean,
    animate: Boolean,
    bottomInset: Dp,
    onNavigateUp: () -> Unit,
    onRefresh: () -> Unit,
    onSwitchWindow: (String) -> Unit,
    onSwitchVolume: (String) -> Unit,
    onEntryClick: (ApfsEntry) -> Unit,
    onStatClick: (ApfsEntry) -> Unit,
    onExportClick: (ApfsEntry) -> Unit,
) {
    val visibleEntries = remember(uiState.entries, showHidden) {
        if (showHidden) uiState.entries else uiState.entries.filterNot { it.name.startsWith(".") }
    }

    Column(modifier = Modifier.fillMaxSize()) {
        TopAppBar(
            title = {
                Column {
                    Text(
                        text = "UniXNU Files",
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Text(
                        text = uiState.currentPath,
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        fontFamily = FontFamily.Monospace,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            },
            navigationIcon = {
                if (uiState.currentPath != "/") {
                    IconButton(onClick = onNavigateUp) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Up")
                    }
                }
            },
            actions = {
                IconButton(onClick = onRefresh) {
                    Icon(Icons.Default.Refresh, contentDescription = "Refresh")
                }
            },
        )

        BusyBar(uiState.isBusy, animate)

        val scan = uiState.scanResult
        if (scan != null && (scan.windows.size > 1 || (scan.container?.volumes?.size ?: 0) > 1)) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState())
                    .padding(horizontal = 16.dp, vertical = 6.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                scan.windows.forEach { win ->
                    FilterChip(
                        selected = win.name == uiState.selectedWindow,
                        onClick = { onSwitchWindow(win.name) },
                        label = { Text("Window: ${win.name}") },
                    )
                }
                scan.container?.volumes?.forEach { vol ->
                    FilterChip(
                        selected = vol.name == uiState.selectedVolume,
                        onClick = { onSwitchVolume(vol.name) },
                        label = { Text("Vol: ${vol.name}") },
                    )
                }
            }
        }

        val listing = uiState.currentPath to visibleEntries
        if (animate) {
            Crossfade(targetState = listing, label = "dir") { (_, entries) ->
                DirectoryList(entries, uiState, bottomInset, onEntryClick, onStatClick, onExportClick)
            }
        } else {
            DirectoryList(listing.second, uiState, bottomInset, onEntryClick, onStatClick, onExportClick)
        }
    }
}

@Composable
private fun BusyBar(busy: Boolean, animate: Boolean) {
    if (!busy) return
    if (animate) {
        LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
    } else {
        // Performance mode: static bar, no per-frame animation.
        HorizontalDivider(thickness = 3.dp, color = MaterialTheme.colorScheme.primary)
    }
}

@Composable
private fun DirectoryList(
    visibleEntries: List<ApfsEntry>,
    uiState: MainUiState,
    bottomInset: Dp,
    onEntryClick: (ApfsEntry) -> Unit,
    onStatClick: (ApfsEntry) -> Unit,
    onExportClick: (ApfsEntry) -> Unit,
) {
        if (visibleEntries.isEmpty() && !uiState.isBusy) {
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(bottom = bottomInset),
                contentAlignment = Alignment.Center,
            ) {
                Text(
                    text = uiState.errorMessage ?: "Directory is empty",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        } else {
            LazyColumn(
                modifier = Modifier.fillMaxSize(),
                contentPadding = PaddingValues(
                    start = 16.dp,
                    end = 16.dp,
                    top = 8.dp,
                    bottom = bottomInset + 16.dp,
                ),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                items(
                    visibleEntries,
                    key = { "${it.inode}_${it.name}" },
                    contentType = { it.kind },
                ) { entry ->
                    FileEntryCard(
                        entry = entry,
                        onClick = { onEntryClick(entry) },
                        onStat = { onStatClick(entry) },
                        onExport = { onExportClick(entry) },
                    )
                }
            }
        }
}

@Composable
private fun FileEntryCard(
    entry: ApfsEntry,
    onClick: () -> Unit,
    onStat: () -> Unit,
    onExport: () -> Unit,
) {
    val icon = when (entry.kind) {
        "dir" -> Icons.Default.Folder
        "symlink" -> Icons.Default.Link
        else -> Icons.AutoMirrored.Filled.InsertDriveFile
    }
    val tint = when (entry.kind) {
        "dir" -> MaterialTheme.colorScheme.primary
        "symlink" -> MaterialTheme.colorScheme.tertiary
        else -> MaterialTheme.colorScheme.onSurfaceVariant
    }

    Card(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Icon(
                imageVector = icon,
                contentDescription = entry.kind,
                tint = tint,
                modifier = Modifier.size(28.dp),
            )
            Spacer(modifier = Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = entry.name,
                    style = MaterialTheme.typography.bodyLarge,
                    fontWeight = FontWeight.Medium,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                val subtitle = buildString {
                    append(entry.modeOctal)
                    if (entry.kind == "file") {
                        append("  •  ")
                        append(formatBytes(entry.size))
                    }
                    if (!entry.symlinkTarget.isNullOrEmpty()) {
                        append("  →  ")
                        append(entry.symlinkTarget)
                    }
                }
                Text(
                    text = subtitle,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    fontFamily = FontFamily.Monospace,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            IconButton(onClick = onStat) {
                Icon(Icons.Default.Info, contentDescription = "Stat")
            }
            if (entry.kind == "file" || entry.kind == "dir") {
                IconButton(onClick = onExport) {
                    Icon(Icons.Default.Download, contentDescription = "Export")
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun InfoTab(
    uiState: MainUiState,
    animate: Boolean,
    bottomInset: Dp,
    onRefresh: () -> Unit,
    onExportLogs: () -> Unit,
    onShareLogs: () -> Unit,
    onReportBug: () -> Unit,
) {
    Column(modifier = Modifier.fillMaxSize()) {
        TopAppBar(
            title = { Text("Partition & APFS Info") },
            actions = {
                IconButton(onClick = onRefresh) {
                    Icon(Icons.Default.Refresh, contentDescription = "Rescan")
                }
            },
        )
        BusyBar(uiState.isBusy, animate)

        val scan = uiState.scanResult
        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(
                start = 16.dp,
                end = 16.dp,
                top = 12.dp,
                bottom = bottomInset + 16.dp,
            ),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            if (scan == null) {
                item(key = "scanning") {
                    Text(
                        text = uiState.errorMessage ?: "Scanning partition...",
                        style = MaterialTheme.typography.bodyMedium,
                    )
                }
            } else {
                item(key = "last_boot") {
                    InfoSectionCard("Last boot") {
                        val lw = scan.logWindow
                        if (lw != null && lw.magicPresent) {
                            InfoRow("Tag", lw.tag ?: "-")
                            InfoRow("Uptime", formatUptime(lw.uptimeS))
                            InfoRow("Panic", if (lw.hasPanic) "YES" else "No")
                        } else {
                            Text(
                                text = scan.logWindowError ?: "No SHLOG001 header in the log window",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                }

                item(key = "partition") {
                    InfoSectionCard("GPT Partition (${scan.partitionByName?.substringAfterLast('/') ?: "device"})") {
                        InfoRow("By-Name Path", scan.partitionByName ?: "Explicit --device")
                        InfoRow("Block Node", scan.devicePath)
                        InfoRow("Partition Size", formatBytes(scan.partitionBytes))
                        InfoRow("Layout", scan.layout)
                        if (scan.windows.isNotEmpty()) {
                            InfoRow(
                                "SHNGROOT Windows",
                                scan.windows.joinToString { "${it.name} (${formatBytes(it.size)})" },
                            )
                        }
                        scan.selectedWindow?.let { w ->
                            InfoRow(
                                "Selected Window",
                                scan.gptPartition?.let { "$w (GPT partition #${it.number} ${it.name})" }
                                    ?: "$w (bare APFS container)",
                            )
                        }
                    }
                }

                item(key = "container") {
                    InfoSectionCard("APFS Container") {
                        val c = scan.container
                        if (c != null) {
                            InfoRow("Container UUID", c.uuid)
                            InfoRow("Block Size", "${c.blockSize} B")
                            InfoRow("Block Count", c.blockCount.toString())
                            InfoRow("Latest XID", c.xid.toString())
                            InfoRow("Volumes", c.volumes.size.toString())
                        } else {
                            Text(
                                text = scan.containerError ?: "No APFS container parsed",
                                color = MaterialTheme.colorScheme.error,
                                style = MaterialTheme.typography.bodySmall,
                            )
                            TextButton(onClick = onReportBug) {
                                Icon(Icons.Default.BugReport, contentDescription = null)
                                Spacer(modifier = Modifier.width(6.dp))
                                Text("Report bug")
                            }
                        }
                    }
                }

                scan.container?.volumes?.forEach { vol ->
                    item(key = "vol_${vol.index}") {
                        InfoSectionCard("Volume #${vol.index}: ${vol.name}") {
                            InfoRow("UUID", vol.uuid)
                            InfoRow("Unencrypted", if (vol.unencrypted) "Yes (plaintext)" else "Encrypted")
                            InfoRow("Sealed", if (vol.sealed) "Yes (hash-verified)" else "No")
                            InfoRow("Files / Dirs / Links", "${vol.numFiles} / ${vol.numDirectories} / ${vol.numSymlinks}")
                            InfoRow("Blocks Alloc/Freed", "${vol.blocksAlloced} / ${vol.blocksFreed}")
                        }
                    }
                }

                item(key = "log_window") {
                    InfoSectionCard("Tail Raw Log Window (SHLOG001)") {
                        val lw = scan.logWindow
                        if (lw != null) {
                            InfoRow("Window Offset", "${lw.windowOffset} B")
                            InfoRow("Window Size", formatBytes(lw.windowBytes))
                            InfoRow("SHLOG001 Header", if (lw.magicPresent) "Detected (v${lw.version ?: 0})" else "Not present (raw)")
                            if (lw.magicPresent) {
                                InfoRow("Tag / Boot ID", "${lw.tag ?: "-"} / ${lw.bootId ?: "-"}")
                                InfoRow("Uptime / Rounds", "${lw.uptimeS ?: 0}s / ${lw.rounds ?: 0}")
                                InfoRow("Slots Written", (lw.slotsWritten ?: 0).toString())
                                InfoRow("Panic Record", if (lw.hasPanic) "YES (SHLOGPN1)" else "None")
                            }
                            Spacer(modifier = Modifier.height(10.dp))
                            Button(
                                onClick = onExportLogs,
                                enabled = !uiState.isBusy,
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Icon(Icons.Default.Archive, contentDescription = null)
                                Spacer(modifier = Modifier.width(8.dp))
                                Text("Pull logs to /sdcard/UniXNU (.tar.gz)")
                            }
                            if (uiState.lastLogsPath != null) {
                                Spacer(modifier = Modifier.height(6.dp))
                                OutlinedButton(
                                    onClick = onShareLogs,
                                    enabled = !uiState.isBusy,
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Icon(Icons.Default.Share, contentDescription = null)
                                    Spacer(modifier = Modifier.width(8.dp))
                                    Text("Share ${uiState.lastLogsPath.substringAfterLast('/')}")
                                }
                            }
                        } else {
                            Text(
                                text = scan.logWindowError ?: "Log window unavailable",
                                color = MaterialTheme.colorScheme.error,
                                style = MaterialTheme.typography.bodySmall,
                            )
                        }
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsTab(
    settings: UserSettings,
    defaultScannerPath: String,
    bottomInset: Dp,
    onSetWindow: (String) -> Unit,
    onSetShowHidden: (Boolean) -> Unit,
    onSetPreviewBytes: (Int) -> Unit,
    onSetCustomScannerPath: (String) -> Unit,
    onSetPerformanceMode: (Boolean) -> Unit,
    partitions: List<PartitionInfo>?,
    partitionsError: String?,
    onLoadPartitions: () -> Unit,
    onSelectPartition: (String) -> Unit,
) {
    var showPartitionPicker by remember { mutableStateOf(false) }
    if (showPartitionPicker) {
        PartitionPickerDialog(
            current = settings.partitionName,
            partitions = partitions,
            error = partitionsError,
            onPick = { name ->
                showPartitionPicker = false
                if (name != settings.partitionName) onSelectPartition(name)
            },
            onDismiss = { showPartitionPicker = false },
        )
    }
    var customPathInput by remember(settings.customScannerPath) {
        mutableStateOf(settings.customScannerPath)
    }

    Column(modifier = Modifier.fillMaxSize()) {
        TopAppBar(title = { Text("Settings") })

        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(
                start = 16.dp,
                end = 16.dp,
                top = 12.dp,
                bottom = bottomInset + 16.dp,
            ),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            item(key = "partition") {
                InfoSectionCard("Partition") {
                    InfoRow("GPT name", settings.partitionName)
                    Text(
                        text = "The scanner looks for this name in every by-name folder " +
                            "(by-name, bootdevice/by-name, platform/*/by-name).",
                        style = MaterialTheme.typography.bodySmall,
                    )
                    Spacer(modifier = Modifier.height(8.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(onClick = {
                            onLoadPartitions()
                            showPartitionPicker = true
                        }) {
                            Text("Choose partition")
                        }
                        if (settings.partitionName != DEFAULT_PARTITION) {
                            TextButton(onClick = { onSelectPartition(DEFAULT_PARTITION) }) {
                                Text("Reset to $DEFAULT_PARTITION")
                            }
                        }
                    }
                }
            }

            item(key = "perf") {
                InfoSectionCard("Performance mode") {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text(
                            text = "Solid bars instead of blur, no animations, smaller scanner cache (2 MiB instead of 16 MiB)",
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.weight(1f).padding(end = 12.dp),
                        )
                        Switch(
                            checked = settings.performanceMode,
                            onCheckedChange = onSetPerformanceMode,
                        )
                    }
                }
            }

            item(key = "window") {
                InfoSectionCard("Default SHNGROOT Window") {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        listOf("auto", "OS", "SystemOS").forEach { opt ->
                            FilterChip(
                                selected = settings.defaultWindow == opt,
                                onClick = { onSetWindow(opt) },
                                label = { Text(opt) },
                            )
                        }
                    }
                }
            }

            item(key = "browser") {
                InfoSectionCard("File Browser") {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text("Show hidden (dot) files")
                        Switch(
                            checked = settings.showHiddenFiles,
                            onCheckedChange = onSetShowHidden,
                        )
                    }
                    Spacer(modifier = Modifier.height(8.dp))
                    Text(
                        text = "Preview max bytes",
                        style = MaterialTheme.typography.labelLarge,
                    )
                    Spacer(modifier = Modifier.height(4.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        listOf(
                            65_536 to "64 KiB",
                            262_144 to "256 KiB",
                            1_048_576 to "1 MiB",
                        ).forEach { (bytes, label) ->
                            FilterChip(
                                selected = settings.previewMaxBytes == bytes,
                                onClick = { onSetPreviewBytes(bytes) },
                                label = { Text(label) },
                            )
                        }
                    }
                }
            }

            item(key = "scanner") {
                InfoSectionCard("Export & Scanner") {
                    InfoRow("Export Directory", "${ScannerClient.EXPORT_BASE_DIR}/")
                    InfoRow("Bundled Scanner", defaultScannerPath)
                    Spacer(modifier = Modifier.height(8.dp))
                    OutlinedTextField(
                        value = customPathInput,
                        onValueChange = { customPathInput = it },
                        label = { Text("Custom scanner binary override (optional)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Spacer(modifier = Modifier.height(8.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(onClick = { onSetCustomScannerPath(customPathInput.trim()) }) {
                            Text("Save Path")
                        }
                        if (settings.customScannerPath.isNotEmpty()) {
                            TextButton(onClick = {
                                customPathInput = ""
                                onSetCustomScannerPath("")
                            }) {
                                Text("Reset")
                            }
                        }
                    }
                }
            }
        }
    }
}

/** Lists GPT partitions; SHNGROOT/APFS ones come first and are tagged. Read-only. */
@Composable
fun PartitionPickerDialog(
    current: String,
    partitions: List<PartitionInfo>?,
    error: String?,
    onPick: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Choose partition") },
        text = {
            when {
                partitions == null -> Box(
                    modifier = Modifier.fillMaxWidth().padding(24.dp),
                    contentAlignment = Alignment.Center,
                ) { CircularProgressIndicator() }
                partitions.isEmpty() -> Text(error ?: "No partitions found under /dev/block.")
                else -> LazyColumn(modifier = Modifier.heightIn(max = 420.dp)) {
                    items(partitions, key = { it.resolvedPath }) { p ->
                        val tag = when (p.layout) {
                            "shngroot" -> "  · UniXNU image"
                            "apfs" -> "  · APFS"
                            else -> ""
                        }
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { onPick(p.name) }
                                .padding(vertical = 10.dp),
                        ) {
                            Text(
                                text = (if (p.name == current) "✓ " else "") + p.name + tag,
                                style = MaterialTheme.typography.bodyLarge,
                                color = if (p.layout != null) MaterialTheme.colorScheme.primary else Color.Unspecified,
                            )
                            Text(
                                text = "${p.sizeBytes?.let { formatBytes(it) } ?: "size unknown"}  ${p.resolvedPath}",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                }
            }
        },
        confirmButton = { TextButton(onClick = onDismiss) { Text("Close") } },
    )
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AboutTab(bottomInset: Dp, onReportBug: () -> Unit) {
    Column(modifier = Modifier.fillMaxSize()) {
        TopAppBar(title = { Text("About") })

        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(
                start = 16.dp,
                end = 16.dp,
                top = 12.dp,
                bottom = bottomInset + 16.dp,
            ),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            item(key = "app") {
                InfoSectionCard("UniXNU File Explorer") {
                    InfoRow("Author", "TheTechGuy69")
                    InfoRow("License", "GPL-3.0-or-later")
                    InfoRow("Target Device", "Redmi Note 14 Pro+ 5G (amethyst)")
                    InfoRow("Partition", "GPT name \"unixnu\" (/dev/block/by-name/unixnu)")
                    Spacer(modifier = Modifier.height(8.dp))
                    OutlinedButton(onClick = onReportBug, modifier = Modifier.fillMaxWidth()) {
                        Icon(Icons.Default.BugReport, contentDescription = null)
                        Spacer(modifier = Modifier.width(8.dp))
                        Text("Report a bug on GitHub")
                    }
                }
            }

            item(key = "safety") {
                InfoSectionCard("Read-Only Safety Model") {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(
                            imageVector = Icons.Default.VerifiedUser,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.primary,
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(
                            text = "Strictly Read-Only Block Access",
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.SemiBold,
                        )
                    }
                    Spacer(modifier = Modifier.height(8.dp))
                    Text(
                        text = "• The Rust scanner opens the block device strictly with O_RDONLY and contains zero partition write code.\n" +
                            "• The Android UI runs as a normal unprivileged process and talks to one root scanner process (`serve`, newline-delimited JSON, schema v1).\n" +
                            "• Exports and packed SHLOG001 log archives are written exclusively under /sdcard/UniXNU/.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }
    }
}

@Composable
fun FileInspectorDialog(
    inspector: FileInspectorState,
    onDismiss: () -> Unit,
    onExport: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = {
            Text(
                text = inspector.entry.name,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                if (inspector.loading) {
                    LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                }
                inspector.error?.let {
                    Text(it, color = MaterialTheme.colorScheme.error)
                }
                inspector.stat?.let { st ->
                    InfoRow("Path", st.path)
                    InfoRow("Inode / Parent", "${st.inode} / ${st.parentId}")
                    InfoRow("Type / Mode", "${st.kind} (${st.modeOctal})")
                    InfoRow("Size", formatBytes(st.size))
                    InfoRow("UID : GID", "${st.uid} : ${st.gid}")
                    InfoRow("Extents", st.extentsCount.toString())
                    st.symlinkTarget?.let { InfoRow("Symlink Target", it) }
                    if (st.xattrs.isNotEmpty()) {
                        InfoRow("Xattrs", st.xattrs.joinToString(", "))
                    }
                }
                inspector.cat?.let { cat ->
                    HorizontalDivider(modifier = Modifier.padding(vertical = 6.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = "Preview (${cat.encoding})",
                            style = MaterialTheme.typography.labelLarge,
                        )
                        if (cat.truncated) {
                            AssistChip(onClick = {}, label = { Text("Truncated") })
                        }
                    }
                    Surface(
                        color = MaterialTheme.colorScheme.surfaceVariant,
                        shape = MaterialTheme.shapes.small,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(
                            text = cat.textPreview.ifEmpty { "<empty file>" },
                            modifier = Modifier.padding(10.dp),
                            style = MaterialTheme.typography.bodySmall,
                            fontFamily = FontFamily.Monospace,
                        )
                    }
                }
            }
        },
        confirmButton = {
            if (inspector.entry.kind == "file" || inspector.entry.kind == "dir") {
                Button(onClick = onExport) {
                    Text("Export to /sdcard/UniXNU")
                }
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Close")
            }
        },
    )
}

@Composable
private fun InfoSectionCard(
    title: String,
    content: @Composable () -> Unit,
) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(16.dp)) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
            )
            Spacer(modifier = Modifier.height(8.dp))
            content()
        }
    }
}

@Composable
private fun InfoRow(label: String, value: String) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 2.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(end = 12.dp),
        )
        Text(
            text = value,
            style = MaterialTheme.typography.bodySmall,
            fontFamily = FontFamily.Monospace,
        )
    }
}

fun formatUptime(seconds: Long?): String {
    if (seconds == null) return "-"
    val h = seconds / 3600
    val m = (seconds % 3600) / 60
    val sec = seconds % 60
    return if (h > 0) "${h}h ${m}m ${sec}s" else if (m > 0) "${m}m ${sec}s" else "${sec}s"
}

/** Shows the full report text (editable) before the user chooses to open GitHub. */
@Composable
fun BugReportDialog(
    initialText: String,
    onDismiss: () -> Unit,
    onOpenGitHub: (title: String, body: String) -> Unit,
) {
    var title by remember { mutableStateOf("Bug: ") }
    var body by remember { mutableStateOf(initialText) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Report a bug") },
        text = {
            Column(
                modifier = Modifier.fillMaxWidth().verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Text(
                    text = "This text will be put into a new GitHub issue in your browser. " +
                        "Nothing is sent until you submit it there. It contains no serial number, " +
                        "IMEI or device ID; edit anything you don't want to share.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                OutlinedTextField(
                    value = title,
                    onValueChange = { title = it },
                    label = { Text("Title") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = body,
                    onValueChange = { body = it },
                    label = { Text("Report") },
                    textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        },
        confirmButton = {
            Button(onClick = { onOpenGitHub(title, body) }) { Text("Open GitHub issue") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
    )
}

fun formatBytes(bytes: Long): String {
    if (bytes < 1024) return "$bytes B"
    val kb = bytes / 1024.0
    if (kb < 1024) return String.format(Locale.US, "%.1f KiB", kb)
    val mb = kb / 1024.0
    if (mb < 1024) return String.format(Locale.US, "%.1f MiB", mb)
    val gb = mb / 1024.0
    return String.format(Locale.US, "%.2f GiB", gb)
}
