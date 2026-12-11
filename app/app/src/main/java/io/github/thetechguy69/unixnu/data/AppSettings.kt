// SPDX-License-Identifier: GPL-3.0-or-later
// Author: TheTechGuy69

package io.github.thetechguy69.unixnu.data

import android.content.Context
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

data class UserSettings(
    val defaultWindow: String = "auto",
    val showHiddenFiles: Boolean = false,
    val previewMaxBytes: Int = 262_144,
    val customScannerPath: String = "",
    /** Performance mode: no blur, no animations, smaller scanner node cache. */
    val performanceMode: Boolean = false,
    /** GPT partition name the scanner opens (searched in every by-name folder). */
    val partitionName: String = DEFAULT_PARTITION,
) {
    val cacheBlocks: Int get() = if (performanceMode) 512 else 4096
}

const val DEFAULT_PARTITION = "unixnu"

/** Same rule as the scanner: 1-64 of [A-Za-z0-9_.-], not "." or "..". */
val PARTITION_NAME_RE = Regex("^(?!\\.{1,2}$)[A-Za-z0-9_.-]{1,64}$")

class SettingsRepository(context: Context) {
    private val prefs = context.getSharedPreferences("unixnu_prefs", Context.MODE_PRIVATE)

    private val _settings = MutableStateFlow(load())
    val settings: StateFlow<UserSettings> = _settings.asStateFlow()

    private fun load(): UserSettings {
        return UserSettings(
            defaultWindow = prefs.getString(KEY_WINDOW, "auto") ?: "auto",
            showHiddenFiles = prefs.getBoolean(KEY_SHOW_HIDDEN, false),
            previewMaxBytes = prefs.getInt(KEY_PREVIEW_BYTES, 262_144),
            customScannerPath = prefs.getString(KEY_CUSTOM_SCANNER, "") ?: "",
            performanceMode = prefs.getBoolean(KEY_PERF_MODE, false),
            partitionName = prefs.getString(KEY_PARTITION, DEFAULT_PARTITION)
                ?.takeIf { it.matches(PARTITION_NAME_RE) } ?: DEFAULT_PARTITION,
        )
    }

    fun setDefaultWindow(window: String) {
        prefs.edit().putString(KEY_WINDOW, window).apply()
        _settings.value = load()
    }

    fun setShowHiddenFiles(show: Boolean) {
        prefs.edit().putBoolean(KEY_SHOW_HIDDEN, show).apply()
        _settings.value = load()
    }

    fun setPreviewMaxBytes(bytes: Int) {
        prefs.edit().putInt(KEY_PREVIEW_BYTES, bytes).apply()
        _settings.value = load()
    }

    fun setCustomScannerPath(path: String) {
        prefs.edit().putString(KEY_CUSTOM_SCANNER, path).apply()
        _settings.value = load()
    }

    fun setPerformanceMode(on: Boolean) {
        prefs.edit().putBoolean(KEY_PERF_MODE, on).apply()
        _settings.value = load()
    }

    fun setPartitionName(name: String) {
        require(name.matches(PARTITION_NAME_RE)) { "Invalid partition name: $name" }
        prefs.edit().putString(KEY_PARTITION, name).apply()
        _settings.value = load()
    }

    companion object {
        private const val KEY_PARTITION = "partition_name"
        private const val KEY_PERF_MODE = "performance_mode"
        private const val KEY_WINDOW = "default_window"
        private const val KEY_SHOW_HIDDEN = "show_hidden"
        private const val KEY_PREVIEW_BYTES = "preview_max_bytes"
        private const val KEY_CUSTOM_SCANNER = "custom_scanner_path"
    }
}
