// SPDX-License-Identifier: GPL-3.0-or-later
// Author: TheTechGuy69

package io.github.thetechguy69.unixnu

import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.animation.Crossfade
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import dev.chrisbanes.haze.HazeDefaults
import dev.chrisbanes.haze.HazeState
import dev.chrisbanes.haze.hazeEffect
import dev.chrisbanes.haze.hazeSource
import io.github.thetechguy69.unixnu.data.ScannerClient
import io.github.thetechguy69.unixnu.ui.AboutTab
import io.github.thetechguy69.unixnu.ui.BugReportDialog
import io.github.thetechguy69.unixnu.ui.FileInspectorDialog
import io.github.thetechguy69.unixnu.ui.FilesTab
import io.github.thetechguy69.unixnu.ui.InfoTab
import io.github.thetechguy69.unixnu.ui.MainViewModel
import io.github.thetechguy69.unixnu.ui.NavTab
import io.github.thetechguy69.unixnu.ui.RootMissingScreen
import io.github.thetechguy69.unixnu.ui.RootUiState
import io.github.thetechguy69.unixnu.ui.SettingsTab
import io.github.thetechguy69.unixnu.ui.theme.UniXNUTheme

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            UniXNUTheme {
                UniXNUApp()
            }
        }
    }
}

@Composable
private fun UniXNUApp(viewModel: MainViewModel = viewModel()) {
    val uiState by viewModel.uiState.collectAsState()
    val settings by viewModel.settings.collectAsState()
    val context = LocalContext.current
    val defaultScannerPath = remember(context) { ScannerClient(context).defaultScannerPath() }

    when (val root = uiState.rootState) {
        is RootUiState.Checking -> {
            RootMissingScreen(
                detail = "Checking root access via `su -c id`...",
                isChecking = true,
                onRetry = viewModel::checkRootAndScan,
            )
        }
        is RootUiState.Missing -> {
            RootMissingScreen(
                detail = root.detail,
                isChecking = uiState.isBusy,
                onRetry = viewModel::checkRootAndScan,
            )
        }
        is RootUiState.Granted -> {
            var currentTab by rememberSaveable { mutableStateOf(NavTab.Files) }
            var bugReportText by remember { mutableStateOf<String?>(null) }
            val animate = !settings.performanceMode
            val onReportBug = { bugReportText = viewModel.buildBugReport() }
            val onShareLogs = {
                viewModel.prepareLogsShare { uri ->
                    val send = Intent(Intent.ACTION_SEND)
                        .setType("application/gzip")
                        .putExtra(Intent.EXTRA_STREAM, uri)
                        .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                    context.startActivity(Intent.createChooser(send, "Share UniXNU logs"))
                }
            }
            val hazeState = remember { HazeState() }
            // Real blur needs RenderEffect (Android 12, API 31). Older devices (e.g. Galaxy S9+
            // on Android 8-10) get the solid Performance-mode bar instead of a see-through tint.
            val blur = animate && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S
            val snackbarHostState = remember { SnackbarHostState() }

            LaunchedEffect(uiState.statusMessage, uiState.errorMessage) {
                val msg = uiState.statusMessage ?: uiState.errorMessage
                if (msg != null) {
                    snackbarHostState.showSnackbar(msg)
                    viewModel.dismissStatus()
                }
            }

            BackHandler(enabled = currentTab == NavTab.Files && uiState.currentPath != "/") {
                viewModel.navigateUp()
            }

            Scaffold(
                snackbarHost = { SnackbarHost(hostState = snackbarHostState) },
                bottomBar = {
                    val barModifier = if (blur) {
                        Modifier
                            .fillMaxWidth()
                            .hazeEffect(
                                state = hazeState,
                                style = HazeDefaults.style(
                                    backgroundColor = MaterialTheme.colorScheme.surface.copy(alpha = 0.68f),
                                    blurRadius = 24.dp,
                                    noiseFactor = 0.04f,
                                ),
                            )
                    } else {
                        Modifier.fillMaxWidth()
                    }
                    NavigationBar(
                        modifier = barModifier,
                        // Performance mode or no RenderEffect: solid bar, no blur pass.
                        containerColor = if (blur) Color.Transparent else MaterialTheme.colorScheme.surfaceContainer,
                    ) {
                        NavTab.entries.forEach { tab ->
                            NavigationBarItem(
                                selected = currentTab == tab,
                                onClick = { currentTab = tab },
                                icon = { Icon(tab.icon, contentDescription = tab.label) },
                                label = { Text(tab.label) },
                            )
                        }
                    }
                },
            ) { innerPadding ->
                Box(
                    modifier = if (blur) Modifier.fillMaxSize().hazeSource(state = hazeState) else Modifier.fillMaxSize(),
                ) {
                    val bottomInset = innerPadding.calculateBottomPadding()
                    val tabContent: @androidx.compose.runtime.Composable (NavTab) -> Unit = { tab -> when (tab) {
                        NavTab.Files -> FilesTab(
                            uiState = uiState,
                            showHidden = settings.showHiddenFiles,
                            animate = animate,
                            bottomInset = bottomInset,
                            onNavigateUp = viewModel::navigateUp,
                            onRefresh = viewModel::refreshAll,
                            onSwitchWindow = viewModel::switchWindow,
                            onSwitchVolume = viewModel::switchVolume,
                            onEntryClick = viewModel::navigateInto,
                            onStatClick = { viewModel.openInspector(it) },
                            onExportClick = viewModel::exportEntry,
                        )
                        NavTab.Info -> InfoTab(
                            uiState = uiState,
                            animate = animate,
                            bottomInset = bottomInset,
                            onRefresh = viewModel::refreshAll,
                            onExportLogs = viewModel::exportLogs,
                            onShareLogs = onShareLogs,
                            onReportBug = onReportBug,
                        )
                        NavTab.Settings -> SettingsTab(
                            settings = settings,
                            defaultScannerPath = defaultScannerPath,
                            bottomInset = bottomInset,
                            onSetWindow = viewModel.settingsRepo::setDefaultWindow,
                            onSetShowHidden = viewModel.settingsRepo::setShowHiddenFiles,
                            onSetPreviewBytes = viewModel.settingsRepo::setPreviewMaxBytes,
                            onSetCustomScannerPath = viewModel.settingsRepo::setCustomScannerPath,
                            onSetPerformanceMode = viewModel.settingsRepo::setPerformanceMode,
                            partitions = uiState.partitions,
                            partitionsError = uiState.partitionsError,
                            onLoadPartitions = viewModel::loadPartitions,
                            onSelectPartition = viewModel::selectPartition,
                        )
                        NavTab.About -> AboutTab(bottomInset = bottomInset, onReportBug = onReportBug)
                    } }
                    if (animate) {
                        Crossfade(targetState = currentTab, label = "tab") { tabContent(it) }
                    } else {
                        tabContent(currentTab)
                    }
                }
            }

            bugReportText?.let { text ->
                BugReportDialog(
                    initialText = text,
                    onDismiss = { bugReportText = null },
                    onOpenGitHub = { title, body ->
                        val uri = Uri.parse(MainViewModel.ISSUES_URL).buildUpon()
                            .appendQueryParameter("title", title)
                            .appendQueryParameter("body", body.take(6000))
                            .build()
                        try {
                            context.startActivity(Intent(Intent.ACTION_VIEW, uri))
                            bugReportText = null
                        } catch (_: ActivityNotFoundException) {
                            Toast.makeText(context, "No browser found", Toast.LENGTH_SHORT).show()
                        }
                    },
                )
            }

            uiState.inspector?.let { insp ->
                FileInspectorDialog(
                    inspector = insp,
                    onDismiss = viewModel::closeInspector,
                    onExport = {
                        viewModel.exportEntry(insp.entry)
                        viewModel.closeInspector()
                    },
                )
            }
        }
    }
}
