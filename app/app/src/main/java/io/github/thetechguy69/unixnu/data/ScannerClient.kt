// SPDX-License-Identifier: GPL-3.0-or-later
// Author: TheTechGuy69

package io.github.thetechguy69.unixnu.data

import android.content.Context
import io.github.thetechguy69.unixnu.model.CatResult
import io.github.thetechguy69.unixnu.model.ExportResult
import io.github.thetechguy69.unixnu.model.LogsResult
import io.github.thetechguy69.unixnu.model.LsResult
import io.github.thetechguy69.unixnu.model.ScanResult
import io.github.thetechguy69.unixnu.model.ScannerJsonParser
import io.github.thetechguy69.unixnu.model.StatResult
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

sealed interface RootCheckResult {
    data object Granted : RootCheckResult
    data class Denied(val detail: String) : RootCheckResult
}

class ScannerClient(private val context: Context) {

    companion object {
        const val EXPORT_BASE_DIR = "/sdcard/UniXNU"
        private const val SCANNER_LIB_NAME = "libunixnu_scanner.so"
    }

    fun defaultScannerPath(): String {
        return File(context.applicationInfo.nativeLibraryDir, SCANNER_LIB_NAME).absolutePath
    }

    suspend fun checkRoot(): RootCheckResult = withContext(Dispatchers.IO) {
        try {
            val proc = ProcessBuilder("su", "-c", "id")
                .redirectErrorStream(true)
                .start()
            val out = proc.inputStream.bufferedReader().readText().trim()
            val code = proc.waitFor()
            if (code == 0 && out.contains("uid=0")) {
                RootCheckResult.Granted
            } else {
                RootCheckResult.Denied(
                    out.ifEmpty { "su exited with code $code (root denied or KernelSU not granted)" },
                )
            }
        } catch (e: Exception) {
            RootCheckResult.Denied(e.message ?: "su binary not found on device")
        }
    }

    suspend fun scan(
        window: String? = null,
        customScannerPath: String = "",
    ): ScanResult {
        val args = buildList {
            if (!window.isNullOrBlank() && window != "auto") {
                add("--window")
                add(window)
            }
            add("scan")
            add("--json")
        }
        return ScannerJsonParser.parseScan(execScannerAsRoot(args, customScannerPath))
    }

    suspend fun ls(
        path: String,
        window: String?,
        volume: String?,
        customScannerPath: String = "",
    ): LsResult {
        val args = buildCommonFlags(window, volume) + listOf("ls", path, "--json")
        return ScannerJsonParser.parseLs(execScannerAsRoot(args, customScannerPath))
    }

    suspend fun stat(
        path: String,
        window: String?,
        volume: String?,
        customScannerPath: String = "",
    ): StatResult {
        val args = buildCommonFlags(window, volume) + listOf("stat", path, "--json")
        return ScannerJsonParser.parseStat(execScannerAsRoot(args, customScannerPath))
    }

    suspend fun cat(
        path: String,
        maxBytes: Int,
        window: String?,
        volume: String?,
        customScannerPath: String = "",
    ): CatResult {
        val args = buildCommonFlags(window, volume) +
            listOf("cat", path, "--max-bytes", maxBytes.toString(), "--json")
        return ScannerJsonParser.parseCat(execScannerAsRoot(args, customScannerPath))
    }

    suspend fun exportToSdcard(
        apfsPath: String,
        window: String?,
        volume: String?,
        customScannerPath: String = "",
    ): ExportResult {
        val safeDest = buildExportDest(apfsPath)
        val args = buildCommonFlags(window, volume) + listOf("export", apfsPath, safeDest, "--json")
        return ScannerJsonParser.parseExport(execScannerAsRoot(args, customScannerPath))
    }

    suspend fun exportLogsToSdcard(
        customScannerPath: String = "",
    ): LogsResult {
        val stamp = SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(Date())
        val dest = "$EXPORT_BASE_DIR/unixnu-logs-$stamp.tar.gz"
        val args = listOf("logs", dest, "--json")
        return ScannerJsonParser.parseLogs(execScannerAsRoot(args, customScannerPath))
    }

    private fun buildCommonFlags(window: String?, volume: String?): List<String> = buildList {
        if (!window.isNullOrBlank() && window != "auto") {
            add("--window")
            add(window)
        }
        if (!volume.isNullOrBlank()) {
            add("--volume")
            add(volume)
        }
    }

    private fun buildExportDest(apfsPath: String): String {
        val cleanSegments = apfsPath.split('/')
            .filter { it.isNotEmpty() && it != "." && it != ".." }
            .map { seg -> seg.replace(Regex("[^A-Za-z0-9._-]"), "_") }
        val rel = if (cleanSegments.isEmpty()) "root_export" else cleanSegments.joinToString("/")
        return "$EXPORT_BASE_DIR/$rel"
    }

    private suspend fun execScannerAsRoot(
        args: List<String>,
        customScannerPath: String,
    ): String = withContext(Dispatchers.IO) {
        val binPath = customScannerPath.trim().ifEmpty { defaultScannerPath() }
        val cmdLine = (listOf(binPath) + args).joinToString(" ") { shellQuote(it) }

        val proc = ProcessBuilder("su", "-c", cmdLine)
            .redirectErrorStream(false)
            .start()

        val stdout = proc.inputStream.bufferedReader().readText()
        val stderr = proc.errorStream.bufferedReader().readText()
        val exitCode = proc.waitFor()

        val trimmedOut = stdout.trim()
        if (trimmedOut.startsWith("{")) {
            return@withContext trimmedOut
        }
        if (exitCode != 0) {
            throw IllegalStateException(
                stderr.trim().ifEmpty { "Scanner exited with code $exitCode" },
            )
        }
        if (trimmedOut.isEmpty()) {
            throw IllegalStateException("Scanner produced empty output")
        }
        trimmedOut
    }

    private fun shellQuote(arg: String): String {
        return "'" + arg.replace("'", "'\"'\"'") + "'"
    }
}
