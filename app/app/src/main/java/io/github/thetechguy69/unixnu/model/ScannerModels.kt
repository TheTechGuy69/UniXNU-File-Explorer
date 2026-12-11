// SPDX-License-Identifier: GPL-3.0-or-later
// Author: TheTechGuy69

package io.github.thetechguy69.unixnu.model

import android.util.Base64
import org.json.JSONObject

data class ShngWindowInfo(
    val name: String,
    val offset: Long,
    val size: Long,
    val sha256: String,
)

data class VolumeInfo(
    val index: Int,
    val oid: Long,
    val name: String,
    val uuid: String,
    val unencrypted: Boolean,
    val numFiles: Long,
    val numDirectories: Long,
    val numSymlinks: Long,
    val blocksAlloced: Long,
    val blocksFreed: Long,
    val sealed: Boolean = false,
)

data class ContainerInfo(
    val uuid: String,
    val blockSize: Int,
    val blockCount: Long,
    val xid: Long,
    val volumes: List<VolumeInfo>,
)

data class LogWindowInfo(
    val magicPresent: Boolean,
    val windowOffset: Long,
    val windowBytes: Long,
    val version: Int?,
    val bootId: String?,
    val tag: String?,
    val uptimeS: Long?,
    val rounds: Long?,
    val writeErrors: Long?,
    val slotsWritten: Long?,
    val msgBytes: Long?,
    val hasPanic: Boolean,
    val diagBytes: Long?,
)

data class GptPartitionInfo(
    val number: Int,
    val name: String,
    val firstLba: Long,
    val lastLba: Long,
)

data class ScanResult(
    val partitionByName: String?,
    val devicePath: String,
    val partitionBytes: Long,
    val layout: String,
    val selectedWindow: String?,
    val windows: List<ShngWindowInfo>,
    val gptPartition: GptPartitionInfo? = null,
    val container: ContainerInfo?,
    val containerError: String?,
    val logWindow: LogWindowInfo?,
    val logWindowError: String?,
)

data class ApfsEntry(
    val name: String,
    val inode: Long,
    val kind: String,
    val size: Long,
    val mode: Int,
    val modeOctal: String,
    val uid: Long,
    val gid: Long,
    val mtimeNs: Long,
    val ctimeNs: Long,
    val symlinkTarget: String?,
)

data class LsResult(
    val window: String?,
    val volume: String,
    val path: String,
    val entries: List<ApfsEntry>,
)

data class StatResult(
    val window: String?,
    val volume: String,
    val path: String,
    val inode: Long,
    val parentId: Long,
    val privateId: Long,
    val kind: String,
    val size: Long,
    val modeOctal: String,
    val uid: Long,
    val gid: Long,
    val nlink: Int,
    val createTimeNs: Long,
    val modTimeNs: Long,
    val extentsCount: Int,
    val symlinkTarget: String?,
    val xattrs: List<String>,
)

data class CatResult(
    val path: String,
    val size: Long,
    val returnedBytes: Int,
    val truncated: Boolean,
    val encoding: String,
    val textPreview: String,
)

data class ExportResult(
    val sourcePath: String,
    val destPath: String,
    val filesExported: Long,
    val bytesExported: Long,
    /** Compressed files skipped in a folder export (exact count). */
    val skippedCompressedCount: Long = 0,
    /** Up to 1000 of their APFS paths. */
    val skippedCompressed: List<String> = emptyList(),
)

data class LogsResult(
    val destPath: String,
    val archiveBytes: Long,
    val archivedFiles: List<String>,
    val logWindow: LogWindowInfo,
)

data class PartitionInfo(
    val name: String,
    val resolvedPath: String,
    val sizeBytes: Long?,
    /** "shngroot", "apfs" or null. */
    val layout: String?,
)

object ScannerJsonParser {
    private const val EXPECTED_SCHEMA = 1

    private fun checkEnvelope(raw: String): JSONObject {
        val obj = JSONObject(raw)
        val schema = obj.optInt("schema", -1)
        if (schema != EXPECTED_SCHEMA) {
            throw IllegalStateException("Unsupported scanner schema $schema (expected $EXPECTED_SCHEMA)")
        }
        if (!obj.optBoolean("ok", false)) {
            val err = obj.optString("error", "Unknown scanner error")
            throw IllegalStateException(err)
        }
        return obj
    }

    fun parseScan(raw: String): ScanResult {
        val obj = checkEnvelope(raw)

        val winArr = obj.optJSONArray("windows")
        val windows = buildList {
            if (winArr != null) {
                for (i in 0 until winArr.length()) {
                    val w = winArr.getJSONObject(i)
                    add(
                        ShngWindowInfo(
                            name = w.getString("name"),
                            offset = w.getLong("offset"),
                            size = w.getLong("size"),
                            sha256 = w.getString("sha256"),
                        ),
                    )
                }
            }
        }

        val cObj = obj.optJSONObject("container")
        val container = cObj?.let { c ->
            val vArr = c.getJSONArray("volumes")
            val vols = buildList {
                for (i in 0 until vArr.length()) {
                    val v = vArr.getJSONObject(i)
                    add(
                        VolumeInfo(
                            index = v.getInt("index"),
                            oid = v.getLong("oid"),
                            name = v.getString("name"),
                            uuid = v.getString("uuid"),
                            unencrypted = v.getBoolean("unencrypted"),
                            numFiles = v.getLong("num_files"),
                            numDirectories = v.getLong("num_directories"),
                            numSymlinks = v.getLong("num_symlinks"),
                            blocksAlloced = v.getLong("blocks_alloced"),
                            blocksFreed = v.getLong("blocks_freed"),
                            sealed = v.optBoolean("sealed", false),
                        ),
                    )
                }
            }
            ContainerInfo(
                uuid = c.getString("uuid"),
                blockSize = c.getInt("block_size"),
                blockCount = c.getLong("block_count"),
                xid = c.getLong("xid"),
                volumes = vols,
            )
        }

        val lwObj = obj.optJSONObject("log_window")
        val logWindow = lwObj?.let(::parseLogWindowObj)

        return ScanResult(
            partitionByName = obj.optString("partition_by_name").ifEmpty { null },
            devicePath = obj.getString("device_path"),
            partitionBytes = obj.getLong("partition_bytes"),
            layout = obj.getString("layout"),
            selectedWindow = obj.optString("selected_window").ifEmpty { null },
            windows = windows,
            gptPartition = obj.optJSONObject("gpt_partition")?.let { g ->
                GptPartitionInfo(
                    number = g.getInt("number"),
                    name = g.optString("name"),
                    firstLba = g.getLong("first_lba"),
                    lastLba = g.getLong("last_lba"),
                )
            },
            container = container,
            containerError = obj.optString("container_error").ifEmpty { null },
            logWindow = logWindow,
            logWindowError = obj.optString("log_window_error").ifEmpty { null },
        )
    }

    private fun parseLogWindowObj(lw: JSONObject): LogWindowInfo {
        return LogWindowInfo(
            magicPresent = lw.getBoolean("magic_present"),
            windowOffset = lw.getLong("window_offset"),
            windowBytes = lw.getLong("window_bytes"),
            version = if (lw.isNull("version")) null else lw.getInt("version"),
            bootId = if (lw.isNull("boot_id")) null else lw.getString("boot_id"),
            tag = if (lw.isNull("tag")) null else lw.getString("tag"),
            uptimeS = if (lw.isNull("uptime_s")) null else lw.getLong("uptime_s"),
            rounds = if (lw.isNull("rounds")) null else lw.getLong("rounds"),
            writeErrors = if (lw.isNull("write_errors")) null else lw.getLong("write_errors"),
            slotsWritten = if (lw.isNull("slots_written")) null else lw.getLong("slots_written"),
            msgBytes = if (lw.isNull("msg_bytes")) null else lw.getLong("msg_bytes"),
            hasPanic = lw.optBoolean("has_panic", false),
            diagBytes = if (lw.isNull("diag_bytes")) null else lw.getLong("diag_bytes"),
        )
    }

    fun parseLs(raw: String): LsResult {
        val obj = checkEnvelope(raw)
        val arr = obj.getJSONArray("entries")
        val entries = buildList {
            for (i in 0 until arr.length()) {
                val e = arr.getJSONObject(i)
                add(
                    ApfsEntry(
                        name = e.getString("name"),
                        inode = e.getLong("inode"),
                        kind = e.getString("kind"),
                        size = e.getLong("size"),
                        mode = e.getInt("mode"),
                        modeOctal = e.getString("mode_octal"),
                        uid = e.getLong("uid"),
                        gid = e.getLong("gid"),
                        mtimeNs = e.getLong("mtime_ns"),
                        ctimeNs = e.getLong("ctime_ns"),
                        symlinkTarget = if (e.isNull("symlink_target")) null else e.getString("symlink_target"),
                    ),
                )
            }
        }
        return LsResult(
            window = if (obj.isNull("window")) null else obj.getString("window"),
            volume = obj.getString("volume"),
            path = obj.getString("path"),
            entries = entries,
        )
    }

    fun parseStat(raw: String): StatResult {
        val obj = checkEnvelope(raw)
        val xArr = obj.getJSONArray("xattrs")
        val xattrs = buildList {
            for (i in 0 until xArr.length()) {
                add(xArr.getString(i))
            }
        }
        return StatResult(
            window = if (obj.isNull("window")) null else obj.getString("window"),
            volume = obj.getString("volume"),
            path = obj.getString("path"),
            inode = obj.getLong("inode"),
            parentId = obj.getLong("parent_id"),
            privateId = obj.getLong("private_id"),
            kind = obj.getString("kind"),
            size = obj.getLong("size"),
            modeOctal = obj.getString("mode_octal"),
            uid = obj.getLong("uid"),
            gid = obj.getLong("gid"),
            nlink = obj.getInt("nlink"),
            createTimeNs = obj.getLong("create_time_ns"),
            modTimeNs = obj.getLong("mod_time_ns"),
            extentsCount = obj.getInt("extents_count"),
            symlinkTarget = if (obj.isNull("symlink_target")) null else obj.getString("symlink_target"),
            xattrs = xattrs,
        )
    }

    fun parseCat(raw: String): CatResult {
        val obj = checkEnvelope(raw)
        val encoding = obj.getString("encoding")
        val rawData = obj.getString("data")
        val textPreview = if (encoding == "utf8") {
            rawData
        } else {
            val bytes = Base64.decode(rawData, Base64.DEFAULT)
            formatHexPreview(bytes)
        }
        return CatResult(
            path = obj.getString("path"),
            size = obj.getLong("size"),
            returnedBytes = obj.getInt("returned_bytes"),
            truncated = obj.getBoolean("truncated"),
            encoding = encoding,
            textPreview = textPreview,
        )
    }

    fun parsePartitions(raw: String): List<PartitionInfo> {
        val arr = checkEnvelope(raw).getJSONArray("partitions")
        return List(arr.length()) { i ->
            val o = arr.getJSONObject(i)
            PartitionInfo(
                name = o.getString("name"),
                resolvedPath = o.getString("resolved_path"),
                sizeBytes = if (o.isNull("size_bytes")) null else o.getLong("size_bytes"),
                layout = if (o.isNull("layout")) null else o.getString("layout"),
            )
        }
    }

    fun parseExport(raw: String): ExportResult {
        val obj = checkEnvelope(raw)
        return ExportResult(
            sourcePath = obj.getString("source_path"),
            destPath = obj.getString("dest_path"),
            filesExported = obj.getLong("files_exported"),
            bytesExported = obj.getLong("bytes_exported"),
            skippedCompressedCount = obj.optLong("skipped_compressed_count", 0),
            skippedCompressed = obj.optJSONArray("skipped_compressed")?.let { arr ->
                List(arr.length()) { arr.getString(it) }
            } ?: emptyList(),
        )
    }

    fun parseLogs(raw: String): LogsResult {
        val obj = checkEnvelope(raw)
        val fArr = obj.getJSONArray("archived_files")
        val files = buildList {
            for (i in 0 until fArr.length()) {
                add(fArr.getString(i))
            }
        }
        return LogsResult(
            destPath = obj.getString("dest_path"),
            archiveBytes = obj.getLong("archive_bytes"),
            archivedFiles = files,
            logWindow = parseLogWindowObj(obj.getJSONObject("log_window")),
        )
    }

    private fun formatHexPreview(bytes: ByteArray, limit: Int = 4096): String {
        val sb = StringBuilder()
        val count = bytes.size.coerceAtMost(limit)
        var offset = 0
        while (offset < count) {
            sb.append(String.format("%06x: ", offset))
            val lineEnd = (offset + 16).coerceAtMost(count)
            for (i in offset until offset + 16) {
                if (i < lineEnd) {
                    sb.append(String.format("%02x ", bytes[i]))
                } else {
                    sb.append("   ")
                }
            }
            sb.append(" ")
            for (i in offset until lineEnd) {
                val b = bytes[i].toInt() and 0xFF
                sb.append(if (b in 0x20..0x7E) b.toChar() else '.')
            }
            sb.append('\n')
            offset += 16
        }
        if (bytes.size > limit) {
            sb.append("\n... (hex preview capped at $limit bytes; export file to inspect full binary)")
        }
        return sb.toString()
    }
}
