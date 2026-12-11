// SPDX-License-Identifier: GPL-3.0-or-later
// Author: TheTechGuy69

package io.github.thetechguy69.unixnu.data

import android.content.Context
import io.github.thetechguy69.unixnu.model.CatResult
import io.github.thetechguy69.unixnu.model.ExportResult
import io.github.thetechguy69.unixnu.model.LogsResult
import io.github.thetechguy69.unixnu.model.LsResult
import io.github.thetechguy69.unixnu.model.PartitionInfo
import io.github.thetechguy69.unixnu.model.ScanResult
import io.github.thetechguy69.unixnu.model.ScannerJsonParser
import io.github.thetechguy69.unixnu.model.StatResult
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.BufferedReader
import java.io.BufferedWriter
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

sealed interface RootCheckResult {
    data object Granted : RootCheckResult
    data class Denied(val detail: String) : RootCheckResult
}

/** What the scanner process is started with; a change restarts the session. */
data class ScannerConfig(
    val customScannerPath: String = "",
    val cacheBlocks: Int = 4096,
    val partitionName: String = DEFAULT_PARTITION,
)

/**
 * Talks to the root scanner. Normally one long-lived `su -c '<scanner> serve'` process
 * answers newline-delimited JSON requests, so containers and the node cache stay open.
 * If a custom scanner binary does not support `serve`, falls back to one `su -c` per call.
 * All process I/O and JSON parsing runs on Dispatchers.IO, never on the main thread.
 */
class ScannerClient(private val context: Context) {

    companion object {
        const val EXPORT_BASE_DIR = "/sdcard/UniXNU"
        private const val SCANNER_LIB_NAME = "libunixnu_scanner.so"
        private const val START_TIMEOUT_MS = 20_000L
        private const val REQUEST_TIMEOUT_MS = 60_000L
        private val DEV_NULL = ProcessBuilder.Redirect.to(File("/dev/null"))
        private val SAFE_ARCHIVE_NAME = Regex("^[A-Za-z0-9._-]+\\.tar\\.gz$")
    }

    @Volatile
    var config: ScannerConfig = ScannerConfig()

    /** Scanner version reported by `ping`, or null in one-shot fallback mode. */
    @Volatile
    var scannerVersion: String? = null
        private set

    private val mutex = Mutex()
    private var proc: Process? = null
    private var writer: BufferedWriter? = null
    private var reader: BufferedReader? = null
    private var sessionConfig: ScannerConfig? = null
    private var oneShotFor: ScannerConfig? = null
    private var nextId = 1L

    fun defaultScannerPath(): String =
        File(context.applicationInfo.nativeLibraryDir, SCANNER_LIB_NAME).absolutePath

    private fun binPath(cfg: ScannerConfig) = cfg.customScannerPath.trim().ifEmpty { defaultScannerPath() }

    suspend fun checkRoot(): RootCheckResult = withContext(Dispatchers.IO) {
        try {
            val proc = ProcessBuilder("su", "-c", "id").redirectErrorStream(true).start()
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

    // ---- public API -------------------------------------------------------------------

    /**
     * Lists GPT partitions (read-only). Runs as its own `su -c` call, not through `serve`:
     * `serve` cannot start while the selected partition is missing, which is when this is needed.
     */
    suspend fun listPartitions(): List<PartitionInfo> = io {
        val cmdLine = "${shellQuote(binPath(config))} partitions --json"
        val p = ProcessBuilder("su", "-c", cmdLine).redirectError(DEV_NULL).start()
        p.outputStream.close()
        val out = p.inputStream.bufferedReader().readText().trim()
        p.waitFor()
        ScannerJsonParser.parsePartitions(out.lineSequence().lastOrNull { it.startsWith("{") } ?: out)
    }

    suspend fun scan(window: String?): ScanResult = io {
        ScannerJsonParser.parseScan(call(req("scan", window)))
    }

    suspend fun ls(path: String, window: String?, volume: String?): LsResult = io {
        ScannerJsonParser.parseLs(call(req("ls", window, volume).put("path", path)))
    }

    suspend fun stat(path: String, window: String?, volume: String?): StatResult = io {
        ScannerJsonParser.parseStat(call(req("stat", window, volume).put("path", path)))
    }

    suspend fun cat(path: String, maxBytes: Int, window: String?, volume: String?): CatResult = io {
        ScannerJsonParser.parseCat(
            call(req("cat", window, volume).put("path", path).put("max_bytes", maxBytes)),
        )
    }

    suspend fun exportToSdcard(apfsPath: String, window: String?, volume: String?): ExportResult = io {
        val r = req("export", window, volume).put("path", apfsPath).put("dest", buildExportDest(apfsPath))
        ScannerJsonParser.parseExport(call(r, timeoutMs = null))
    }

    suspend fun exportLogsToSdcard(): LogsResult = io {
        val stamp = SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(Date())
        val r = req("logs").put("dest", "$EXPORT_BASE_DIR/unixnu-logs-$stamp.tar.gz")
        ScannerJsonParser.parseLogs(call(r, timeoutMs = null))
    }

    /**
     * Copy a log archive the scanner wrote under /sdcard/UniXNU/ into the app's own cache
     * (root only reads it; the app process does the writing) so it can be shared.
     */
    suspend fun copyArchiveToCache(destPath: String): File = withContext(Dispatchers.IO) {
        val f = File(destPath)
        require(f.parent == EXPORT_BASE_DIR && SAFE_ARCHIVE_NAME.matches(f.name)) {
            "Refusing to share unexpected path $destPath"
        }
        val outDir = File(context.cacheDir, "shared").apply { mkdirs() }
        outDir.listFiles()?.forEach { it.delete() }
        val out = File(outDir, f.name)
        val p = ProcessBuilder("su", "-c", "cat ${shellQuote(destPath)}")
            .redirectError(DEV_NULL)
            .start()
        p.outputStream.close()
        p.inputStream.use { input -> out.outputStream().use { input.copyTo(it) } }
        check(p.waitFor() == 0 && out.length() > 0) { "Could not read $destPath" }
        out
    }

    suspend fun close() = withContext(Dispatchers.IO) { mutex.withLock { stopSession() } }

    // ---- transport --------------------------------------------------------------------

    private suspend fun <T> io(block: suspend () -> T): T = withContext(Dispatchers.IO) { block() }

    private fun req(cmd: String, window: String? = null, volume: String? = null): JSONObject =
        JSONObject().put("cmd", cmd).apply {
            if (!window.isNullOrBlank() && window != "auto") put("window", window)
            if (!volume.isNullOrBlank()) put("volume", volume)
        }

    private suspend fun call(request: JSONObject, timeoutMs: Long? = REQUEST_TIMEOUT_MS): String =
        mutex.withLock {
            val cfg = config
            if (oneShotFor == cfg) return@withLock oneShot(request, cfg)
            if (!ensureSession(cfg)) {
                oneShotFor = cfg
                scannerVersion = null
                return@withLock oneShot(request, cfg)
            }
            try {
                exchange(request, timeoutMs)
            } catch (e: Exception) {
                // The session died (timeout, crash, su revoked): restart once and retry.
                stopSession()
                if (!ensureSession(cfg)) throw e
                exchange(request, timeoutMs)
            }
        }

    /** Starts `serve` if needed. False if the binary does not speak the serve protocol. */
    private fun ensureSession(cfg: ScannerConfig): Boolean {
        if (proc?.isAlive == true && sessionConfig == cfg) return true
        stopSession()
        val cmdLine = "${shellQuote(binPath(cfg))}${partitionArg(cfg)} --json serve --cache-blocks ${cfg.cacheBlocks}"
        val p = ProcessBuilder("su", "-c", cmdLine)
            .redirectError(DEV_NULL)
            .start()
        proc = p
        writer = p.outputStream.bufferedWriter()
        reader = p.inputStream.bufferedReader()
        sessionConfig = cfg
        return try {
            val pong = JSONObject(exchange(JSONObject().put("cmd", "ping"), START_TIMEOUT_MS))
            scannerVersion = pong.optString("version").ifEmpty { null }
            true
        } catch (e: Exception) {
            stopSession()
            if (cfg.customScannerPath.isBlank()) {
                throw IllegalStateException("Bundled scanner did not start: ${e.message}", e)
            }
            false
        }
    }

    private fun exchange(request: JSONObject, timeoutMs: Long?): String {
        val p = proc ?: throw IllegalStateException("Scanner session not running")
        val id = nextId++
        request.put("id", id)
        val watchdog = timeoutMs?.let { ms ->
            Thread {
                try {
                    Thread.sleep(ms)
                    p.destroy()
                } catch (_: InterruptedException) {
                }
            }.apply {
                isDaemon = true
                start()
            }
        }
        try {
            writer!!.apply {
                write(request.toString())
                write("\n")
                flush()
            }
            while (true) {
                val line = reader!!.readLine()
                    ?: throw IllegalStateException(
                        if (watchdog != null && !p.isAlive) "Scanner timed out" else "Scanner exited",
                    )
                val trimmed = line.trim()
                if (!trimmed.startsWith("{")) continue
                val obj = JSONObject(trimmed)
                if (obj.optLong("id", -1) == id) return trimmed
                // Startup failure (e.g. partition not found): the scanner's own error line.
                if (!obj.has("id") && !obj.optBoolean("ok", true)) {
                    throw IllegalStateException(obj.optString("error", "Scanner failed"))
                }
            }
        } finally {
            watchdog?.interrupt()
        }
    }

    private fun stopSession() {
        runCatching { writer?.close() }
        runCatching { proc?.destroy() }
        proc = null
        writer = null
        reader = null
        sessionConfig = null
    }

    /** Fallback: one `su -c` per request, same arguments as the CLI. */
    private fun oneShot(r: JSONObject, cfg: ScannerConfig): String {
        val args = buildList {
            if (cfg.partitionName != DEFAULT_PARTITION) { add("--partition"); add(cfg.partitionName) }
            r.optString("window").takeIf { it.isNotEmpty() }?.let { add("--window"); add(it) }
            r.optString("volume").takeIf { it.isNotEmpty() }?.let { add("--volume"); add(it) }
            val cmd = r.getString("cmd")
            add(cmd)
            if (cmd in setOf("ls", "stat", "cat", "export")) add(r.getString("path"))
            if (cmd == "cat") { add("--max-bytes"); add(r.getInt("max_bytes").toString()) }
            if (cmd == "export" || cmd == "logs") add(r.getString("dest"))
            add("--json")
        }
        val cmdLine = (listOf(binPath(cfg)) + args).joinToString(" ") { shellQuote(it) }
        val p = ProcessBuilder("su", "-c", cmdLine).start()
        p.outputStream.close()
        val stdout = p.inputStream.bufferedReader().readText().trim()
        val stderr = p.errorStream.bufferedReader().readText().trim()
        val code = p.waitFor()
        if (stdout.startsWith("{")) return stdout
        throw IllegalStateException(stderr.ifEmpty { "Scanner exited with code $code" })
    }

    private fun buildExportDest(apfsPath: String): String {
        val cleanSegments = apfsPath.split('/')
            .filter { it.isNotEmpty() && it != "." && it != ".." }
            .map { seg -> seg.replace(Regex("[^A-Za-z0-9._-]"), "_") }
        val rel = if (cleanSegments.isEmpty()) "root_export" else cleanSegments.joinToString("/")
        return "$EXPORT_BASE_DIR/$rel"
    }

    /** `--partition` only when not the default, so older custom scanner binaries keep working. */
    private fun partitionArg(cfg: ScannerConfig): String =
        if (cfg.partitionName == DEFAULT_PARTITION) "" else " --partition ${shellQuote(cfg.partitionName)}"

    private fun shellQuote(arg: String): String = "'" + arg.replace("'", "'\"'\"'") + "'"
}
