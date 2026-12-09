// SPDX-License-Identifier: GPL-3.0-or-later
// Author: TheTechGuy69

package io.github.thetechguy69.unixnu.ui

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import io.github.thetechguy69.unixnu.data.RootCheckResult
import io.github.thetechguy69.unixnu.data.ScannerClient
import io.github.thetechguy69.unixnu.data.SettingsRepository
import io.github.thetechguy69.unixnu.data.UserSettings
import io.github.thetechguy69.unixnu.model.ApfsEntry
import io.github.thetechguy69.unixnu.model.CatResult
import io.github.thetechguy69.unixnu.model.ScanResult
import io.github.thetechguy69.unixnu.model.StatResult
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

sealed interface RootUiState {
    data object Checking : RootUiState
    data class Missing(val detail: String) : RootUiState
    data object Granted : RootUiState
}

data class FileInspectorState(
    val entry: ApfsEntry,
    val stat: StatResult? = null,
    val cat: CatResult? = null,
    val loading: Boolean = true,
    val error: String? = null,
)

data class MainUiState(
    val rootState: RootUiState = RootUiState.Checking,
    val scanResult: ScanResult? = null,
    val selectedWindow: String? = null,
    val selectedVolume: String? = null,
    val currentPath: String = "/",
    val entries: List<ApfsEntry> = emptyList(),
    val isBusy: Boolean = false,
    val errorMessage: String? = null,
    val statusMessage: String? = null,
    val inspector: FileInspectorState? = null,
)

class MainViewModel(application: Application) : AndroidViewModel(application) {
    private val scanner = ScannerClient(application)
    val settingsRepo = SettingsRepository(application)
    val settings: StateFlow<UserSettings> = settingsRepo.settings

    private val _uiState = MutableStateFlow(MainUiState())
    val uiState: StateFlow<MainUiState> = _uiState.asStateFlow()

    init {
        checkRootAndScan()
    }

    fun checkRootAndScan() {
        viewModelScope.launch {
            _uiState.update {
                it.copy(
                    rootState = RootUiState.Checking,
                    errorMessage = null,
                    isBusy = true,
                )
            }
            when (val res = scanner.checkRoot()) {
                is RootCheckResult.Denied -> {
                    _uiState.update {
                        it.copy(
                            rootState = RootUiState.Missing(res.detail),
                            isBusy = false,
                        )
                    }
                }
                is RootCheckResult.Granted -> {
                    _uiState.update { it.copy(rootState = RootUiState.Granted) }
                    performScanAndLoadRoot()
                }
            }
        }
    }

    fun refreshAll() {
        viewModelScope.launch {
            performScanAndLoadRoot()
        }
    }

    private suspend fun performScanAndLoadRoot() {
        val cfg = settings.value
        val reqWindow = _uiState.value.selectedWindow ?: cfg.defaultWindow
        _uiState.update { it.copy(isBusy = true, errorMessage = null) }
        try {
            val scan = scanner.scan(
                window = reqWindow,
                customScannerPath = cfg.customScannerPath,
            )
            val activeWindow = scan.selectedWindow
            val activeVolume = _uiState.value.selectedVolume
                ?: scan.container?.volumes?.firstOrNull()?.name

            _uiState.update {
                it.copy(
                    scanResult = scan,
                    selectedWindow = activeWindow,
                    selectedVolume = activeVolume,
                )
            }
            if (scan.container != null && activeVolume != null) {
                loadDirectoryInternal("/", activeWindow, activeVolume)
            } else {
                _uiState.update {
                    it.copy(
                        entries = emptyList(),
                        isBusy = false,
                        errorMessage = scan.containerError,
                    )
                }
            }
        } catch (e: Exception) {
            _uiState.update {
                it.copy(
                    isBusy = false,
                    errorMessage = e.message ?: "Scan failed",
                )
            }
        }
    }

    fun loadDirectory(path: String) {
        viewModelScope.launch {
            val state = _uiState.value
            loadDirectoryInternal(path, state.selectedWindow, state.selectedVolume)
        }
    }

    private suspend fun loadDirectoryInternal(
        path: String,
        window: String?,
        volume: String?,
    ) {
        val cfg = settings.value
        _uiState.update { it.copy(isBusy = true, errorMessage = null) }
        try {
            val ls = scanner.ls(
                path = path,
                window = window,
                volume = volume,
                customScannerPath = cfg.customScannerPath,
            )
            _uiState.update {
                it.copy(
                    currentPath = ls.path,
                    entries = ls.entries,
                    isBusy = false,
                )
            }
        } catch (e: Exception) {
            _uiState.update {
                it.copy(
                    isBusy = false,
                    errorMessage = e.message ?: "Failed to list $path",
                )
            }
        }
    }

    fun navigateInto(entry: ApfsEntry) {
        val base = _uiState.value.currentPath
        val target = if (base == "/") "/${entry.name}" else "$base/${entry.name}"
        if (entry.kind == "dir") {
            loadDirectory(target)
        } else {
            openInspector(entry, target)
        }
    }

    fun navigateUp() {
        val cur = _uiState.value.currentPath
        if (cur == "/") return
        val parent = cur.substringBeforeLast('/', "").ifEmpty { "/" }
        loadDirectory(parent)
    }

    fun switchWindow(windowName: String) {
        viewModelScope.launch {
            _uiState.update {
                it.copy(
                    selectedWindow = windowName,
                    selectedVolume = null,
                    currentPath = "/",
                )
            }
            performScanAndLoadRoot()
        }
    }

    fun switchVolume(volumeName: String) {
        viewModelScope.launch {
            _uiState.update {
                it.copy(
                    selectedVolume = volumeName,
                    currentPath = "/",
                )
            }
            loadDirectoryInternal("/", _uiState.value.selectedWindow, volumeName)
        }
    }

    fun openInspector(entry: ApfsEntry, fullPath: String? = null) {
        val base = _uiState.value.currentPath
        val target = fullPath ?: if (base == "/") "/${entry.name}" else "$base/${entry.name}"
        val state = _uiState.value
        val cfg = settings.value

        _uiState.update {
            it.copy(inspector = FileInspectorState(entry = entry, loading = true))
        }

        viewModelScope.launch {
            try {
                val statRes = scanner.stat(
                    path = target,
                    window = state.selectedWindow,
                    volume = state.selectedVolume,
                    customScannerPath = cfg.customScannerPath,
                )
                val catRes = if (entry.kind == "file" || entry.kind == "symlink") {
                    runCatching {
                        scanner.cat(
                            path = target,
                            maxBytes = cfg.previewMaxBytes,
                            window = state.selectedWindow,
                            volume = state.selectedVolume,
                            customScannerPath = cfg.customScannerPath,
                        )
                    }.getOrNull()
                } else {
                    null
                }
                _uiState.update {
                    it.copy(
                        inspector = FileInspectorState(
                            entry = entry,
                            stat = statRes,
                            cat = catRes,
                            loading = false,
                        ),
                    )
                }
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(
                        inspector = FileInspectorState(
                            entry = entry,
                            loading = false,
                            error = e.message ?: "Inspection failed",
                        ),
                    )
                }
            }
        }
    }

    fun closeInspector() {
        _uiState.update { it.copy(inspector = null) }
    }

    fun exportEntry(entry: ApfsEntry) {
        val base = _uiState.value.currentPath
        val target = if (base == "/") "/${entry.name}" else "$base/${entry.name}"
        exportPath(target)
    }

    fun exportPath(apfsPath: String) {
        val state = _uiState.value
        val cfg = settings.value
        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true, errorMessage = null) }
            try {
                val res = scanner.exportToSdcard(
                    apfsPath = apfsPath,
                    window = state.selectedWindow,
                    volume = state.selectedVolume,
                    customScannerPath = cfg.customScannerPath,
                )
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        statusMessage = "Exported ${res.filesExported} file(s) (${res.bytesExported} B) -> ${res.destPath}",
                    )
                }
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        errorMessage = e.message ?: "Export failed",
                    )
                }
            }
        }
    }

    fun exportLogs() {
        val cfg = settings.value
        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true, errorMessage = null) }
            try {
                val res = scanner.exportLogsToSdcard(customScannerPath = cfg.customScannerPath)
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        statusMessage = "Packed log archive (${res.archiveBytes} B) -> ${res.destPath}",
                    )
                }
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        errorMessage = e.message ?: "Log export failed",
                    )
                }
            }
        }
    }

    fun dismissStatus() {
        _uiState.update { it.copy(statusMessage = null, errorMessage = null) }
    }
}
