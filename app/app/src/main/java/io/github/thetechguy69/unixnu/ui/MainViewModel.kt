// SPDX-License-Identifier: GPL-3.0-or-later
// Author: TheTechGuy69

package io.github.thetechguy69.unixnu.ui

import android.app.Application
import android.net.Uri
import android.os.Build
import android.os.SystemClock
import android.util.Log
import androidx.core.content.FileProvider
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import io.github.thetechguy69.unixnu.BuildConfig
import io.github.thetechguy69.unixnu.data.PARTITION_NAME_RE
import io.github.thetechguy69.unixnu.data.RootCheckResult
import io.github.thetechguy69.unixnu.data.ScannerClient
import io.github.thetechguy69.unixnu.data.ScannerConfig
import io.github.thetechguy69.unixnu.data.SettingsRepository
import io.github.thetechguy69.unixnu.data.UserSettings
import io.github.thetechguy69.unixnu.model.ApfsEntry
import io.github.thetechguy69.unixnu.model.CatResult
import io.github.thetechguy69.unixnu.model.PartitionInfo
import io.github.thetechguy69.unixnu.model.ScanResult
import io.github.thetechguy69.unixnu.model.StatResult
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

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
    /** Most recent error, kept for bug reports after the snackbar is gone. */
    val lastError: String? = null,
    /** Last log archive written under /sdcard/UniXNU/ (for the share button). */
    val lastLogsPath: String? = null,
    /** Partition picker: null until loaded. */
    val partitions: List<PartitionInfo>? = null,
    val partitionsError: String? = null,
)

class MainViewModel(application: Application) : AndroidViewModel(application) {
    private val scanner = ScannerClient(application)
    val settingsRepo = SettingsRepository(application)
    val settings: StateFlow<UserSettings> = settingsRepo.settings

    private val _uiState = MutableStateFlow(MainUiState())
    val uiState: StateFlow<MainUiState> = _uiState.asStateFlow()

    /** Directory listings never change (the partition is read-only), so cache them. */
    private val dirCache = object : LinkedHashMap<String, List<ApfsEntry>>(32, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, List<ApfsEntry>>) =
            size > 64
    }

    init {
        viewModelScope.launch {
            settings.collect { s ->
                scanner.config = ScannerConfig(s.customScannerPath, s.cacheBlocks, s.partitionName)
            }
        }
        checkRootAndScan()
    }

    override fun onCleared() {
        viewModelScope.launch(NonCancellable) { scanner.close() }
        super.onCleared()
    }

    private fun fail(msg: String) {
        _uiState.update { it.copy(isBusy = false, errorMessage = msg, lastError = msg) }
    }

    private inline fun <T> timed(what: String, block: () -> T): T {
        val t0 = SystemClock.elapsedRealtime()
        try {
            return block()
        } finally {
            Log.i(PERF_TAG, "$what took ${SystemClock.elapsedRealtime() - t0} ms")
        }
    }

    fun checkRootAndScan() {
        viewModelScope.launch {
            _uiState.update {
                it.copy(rootState = RootUiState.Checking, errorMessage = null, isBusy = true)
            }
            when (val res = scanner.checkRoot()) {
                is RootCheckResult.Denied -> {
                    _uiState.update {
                        it.copy(rootState = RootUiState.Missing(res.detail), isBusy = false)
                    }
                }
                is RootCheckResult.Granted -> {
                    _uiState.update { it.copy(rootState = RootUiState.Granted) }
                    performScanAndLoadRoot()
                }
            }
        }
    }

    fun loadPartitions() {
        viewModelScope.launch {
            _uiState.update { it.copy(partitions = null, partitionsError = null) }
            try {
                val list = timed("partitions") { scanner.listPartitions() }
                // Likely candidates (SHNGROOT / APFS at block 0) first.
                val sorted = list.sortedWith(compareBy({ it.layout == null }, { it.name.lowercase() }))
                _uiState.update { it.copy(partitions = sorted) }
            } catch (e: Exception) {
                _uiState.update { it.copy(partitions = emptyList(), partitionsError = e.message ?: "Could not list partitions") }
            }
        }
    }

    /** Switch to another GPT partition: restarts the scanner on it and rescans. */
    fun selectPartition(name: String) {
        if (!name.matches(PARTITION_NAME_RE)) return
        settingsRepo.setPartitionName(name)
        val s = settings.value
        scanner.config = ScannerConfig(s.customScannerPath, s.cacheBlocks, name)
        dirCache.clear()
        _uiState.update {
            it.copy(scanResult = null, selectedWindow = null, selectedVolume = null, entries = emptyList(), currentPath = "/")
        }
        viewModelScope.launch { performScanAndLoadRoot() }
    }

    fun refreshAll() {
        dirCache.clear()
        viewModelScope.launch { performScanAndLoadRoot() }
    }

    private suspend fun performScanAndLoadRoot() {
        val cfg = settings.value
        val reqWindow = _uiState.value.selectedWindow ?: cfg.defaultWindow
        _uiState.update { it.copy(isBusy = true, errorMessage = null) }
        try {
            val scan = timed("scan window=$reqWindow") { scanner.scan(reqWindow) }
            val activeWindow = scan.selectedWindow
            val activeVolume = _uiState.value.selectedVolume
                ?: scan.container?.volumes?.firstOrNull()?.name

            _uiState.update {
                it.copy(scanResult = scan, selectedWindow = activeWindow, selectedVolume = activeVolume)
            }
            if (scan.container != null && activeVolume != null) {
                loadDirectoryInternal("/", activeWindow, activeVolume)
            } else {
                _uiState.update { it.copy(entries = emptyList()) }
                fail(scan.containerError ?: "No APFS container found")
            }
        } catch (e: Exception) {
            val msg = e.message ?: "Scan failed"
            fail(if ("partition not found" in msg) "$msg. Choose the partition in Settings." else msg)
        }
    }

    fun loadDirectory(path: String) {
        viewModelScope.launch {
            val state = _uiState.value
            loadDirectoryInternal(path, state.selectedWindow, state.selectedVolume)
        }
    }

    private suspend fun loadDirectoryInternal(path: String, window: String?, volume: String?) {
        val key = "$window|$volume|$path"
        dirCache[key]?.let { cached ->
            Log.i(PERF_TAG, "ls $path served from app cache (${cached.size} entries)")
            _uiState.update { it.copy(currentPath = path, entries = cached, errorMessage = null) }
            return
        }
        _uiState.update { it.copy(isBusy = true, errorMessage = null) }
        try {
            val ls = timed("ls $path") { scanner.ls(path, window, volume) }
            dirCache[key] = ls.entries
            _uiState.update { it.copy(currentPath = ls.path, entries = ls.entries, isBusy = false) }
        } catch (e: Exception) {
            fail(e.message ?: "Failed to list $path")
        }
    }

    private fun childPath(name: String): String {
        val base = _uiState.value.currentPath
        return if (base == "/") "/$name" else "$base/$name"
    }

    fun navigateInto(entry: ApfsEntry) {
        val target = childPath(entry.name)
        if (entry.kind == "dir") loadDirectory(target) else openInspector(entry, target)
    }

    fun navigateUp() {
        val cur = _uiState.value.currentPath
        if (cur == "/") return
        loadDirectory(cur.substringBeforeLast('/', "").ifEmpty { "/" })
    }

    fun switchWindow(windowName: String) {
        viewModelScope.launch {
            _uiState.update {
                it.copy(selectedWindow = windowName, selectedVolume = null, currentPath = "/")
            }
            performScanAndLoadRoot()
        }
    }

    fun switchVolume(volumeName: String) {
        viewModelScope.launch {
            _uiState.update { it.copy(selectedVolume = volumeName, currentPath = "/") }
            loadDirectoryInternal("/", _uiState.value.selectedWindow, volumeName)
        }
    }

    fun openInspector(entry: ApfsEntry, fullPath: String? = null) {
        val target = fullPath ?: childPath(entry.name)
        val state = _uiState.value
        val cfg = settings.value
        _uiState.update { it.copy(inspector = FileInspectorState(entry = entry, loading = true)) }

        viewModelScope.launch {
            try {
                val statRes = scanner.stat(target, state.selectedWindow, state.selectedVolume)
                val catRes = if (entry.kind == "file" || entry.kind == "symlink") {
                    runCatching {
                        scanner.cat(target, cfg.previewMaxBytes, state.selectedWindow, state.selectedVolume)
                    }.getOrNull()
                } else {
                    null
                }
                _uiState.update {
                    it.copy(
                        inspector = FileInspectorState(
                            entry = entry, stat = statRes, cat = catRes, loading = false,
                        ),
                    )
                }
            } catch (e: Exception) {
                val msg = e.message ?: "Inspection failed"
                _uiState.update {
                    it.copy(
                        inspector = FileInspectorState(entry = entry, loading = false, error = msg),
                        lastError = msg,
                    )
                }
            }
        }
    }

    fun closeInspector() {
        _uiState.update { it.copy(inspector = null) }
    }

    fun exportEntry(entry: ApfsEntry) = exportPath(childPath(entry.name))

    fun exportPath(apfsPath: String) {
        val state = _uiState.value
        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true, errorMessage = null) }
            try {
                val res = timed("export $apfsPath") {
                    scanner.exportToSdcard(apfsPath, state.selectedWindow, state.selectedVolume)
                }
                res.skippedCompressed.forEach { Log.i(PERF_TAG, "export skipped compressed: $it") }
                val skipped = when (res.skippedCompressedCount) {
                    0L -> ""
                    1L -> "; 1 compressed file skipped"
                    else -> "; ${res.skippedCompressedCount} compressed files skipped"
                }
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        statusMessage = "Exported ${res.filesExported} file(s) (${res.bytesExported} B) -> ${res.destPath}$skipped",
                    )
                }
            } catch (e: Exception) {
                fail(e.message ?: "Export failed")
            }
        }
    }

    fun exportLogs() {
        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true, errorMessage = null) }
            try {
                val res = timed("logs") { scanner.exportLogsToSdcard() }
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        lastLogsPath = res.destPath,
                        statusMessage = "Packed log archive (${res.archiveBytes} B) -> ${res.destPath}",
                    )
                }
            } catch (e: Exception) {
                fail(e.message ?: "Log export failed")
            }
        }
    }

    /** Copies the last log archive into app cache and hands back a shareable content URI. */
    fun prepareLogsShare(onReady: (Uri) -> Unit) {
        val path = _uiState.value.lastLogsPath ?: return
        viewModelScope.launch {
            try {
                val file = scanner.copyArchiveToCache(path)
                val app = getApplication<Application>()
                val uri = withContext(kotlinx.coroutines.Dispatchers.IO) {
                    FileProvider.getUriForFile(app, "${app.packageName}.files", file)
                }
                onReady(uri)
            } catch (e: Exception) {
                fail(e.message ?: "Could not prepare log archive for sharing")
            }
        }
    }

    /**
     * Bug report text shown to the user before anything is sent. Contains app/scanner/Android
     * versions, partition layout and the last error. No serial, IMEI, model or device IDs.
     */
    fun buildBugReport(): String {
        val s = _uiState.value
        val scan = s.scanResult
        return buildString {
            appendLine("**Versions**")
            appendLine("- App: ${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE})")
            appendLine("- Scanner: ${scanner.scannerVersion ?: "unknown (one-shot mode)"}")
            appendLine("- Android: ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})")
            appendLine()
            appendLine("**Partition**")
            appendLine("- Layout: ${scan?.layout ?: "not scanned"}")
            appendLine("- Window: ${s.selectedWindow ?: "-"}")
            scan?.gptPartition?.let { appendLine("- GPT partition: #${it.number} ${it.name}") }
            scan?.container?.let { c ->
                appendLine("- Container: block_size=${c.blockSize}, blocks=${c.blockCount}, xid=${c.xid}")
                c.volumes.forEach { v -> appendLine("  - Volume ${v.index}: sealed=${v.sealed}") }
            }
            scan?.containerError?.let { appendLine("- Container error: $it") }
            appendLine("- Path: ${s.currentPath}")
            appendLine()
            appendLine("**Error**")
            appendLine("```")
            appendLine((s.lastError ?: "(none)").take(2000))
            appendLine("```")
            appendLine()
            appendLine("**What happened / steps to reproduce**")
            appendLine()
        }
    }

    fun dismissStatus() {
        _uiState.update { it.copy(statusMessage = null, errorMessage = null) }
    }

    companion object {
        const val PERF_TAG = "UniXNUPerf"
        const val ISSUES_URL = "https://github.com/TheTechGuy69/UniXNU-File-Explorer/issues/new"
    }
}
