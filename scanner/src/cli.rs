// SPDX-License-Identifier: GPL-3.0-or-later
// Author: TheTechGuy69

use std::path::PathBuf;

use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    name = "unixnu-scanner",
    version,
    about = "Read-only APFS and UniXNU log-window scanner (GPL-3.0-or-later, Author: TheTechGuy69)"
)]
pub struct Cli {
    /// Emit versioned JSON ("schema": 1) output
    #[arg(long, global = true)]
    pub json: bool,

    /// Explicit path to block device or APFS image dump (defaults to /dev/block/by-name/unixnu)
    #[arg(long, global = true, alias = "image", conflicts_with = "partition")]
    pub device: Option<PathBuf>,

    /// GPT partition name to open, searched in every by-name folder (default: unixnu)
    #[arg(long, global = true)]
    pub partition: Option<String>,

    /// Select SHNGROOT window name (e.g. OS or SystemOS)
    #[arg(long, global = true)]
    pub window: Option<String>,

    /// Select APFS volume by index, name, or UUID
    #[arg(long, global = true)]
    pub volume: Option<String>,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Scan the unixnu partition, APFS container, volumes, and tail log window
    Scan,

    /// List directory entries at an APFS path
    Ls {
        #[arg(default_value = "/")]
        path: String,
    },

    /// Display metadata for an APFS path
    Stat { path: String },

    /// Read file contents from APFS
    Cat {
        path: String,
        /// Maximum bytes to return (prevents large allocations on giant binaries)
        #[arg(long, default_value_t = 1048576)]
        max_bytes: usize,
    },

    /// Export a file or directory read-only from APFS to a destination path
    Export { path: String, dest: PathBuf },

    /// Long-lived mode: read newline-delimited JSON requests on stdin, answer on stdout.
    /// Keeps containers and the node cache open between requests.
    Serve {
        /// Maximum cached metadata blocks per opened window (0 disables the cache)
        #[arg(long, default_value_t = crate::session::DEFAULT_CACHE_BLOCKS)]
        cache_blocks: usize,
    },

    /// Diagnostic (read-only): for each FS-tree root child of a sealed volume, report which
    /// pointer route (physical, OMAP at latest/snapshot xid, snapshot tree) matches its hash
    #[command(hide = true)]
    SealProbe,

    /// List GPT partitions from the by-name folders (read-only; tags SHNGROOT/APFS ones).
    /// Opens no partition first, so it works when the selected one is missing.
    Partitions,

    /// Read the raw log window at the end of the partition and pack it as .tar.gz
    Logs {
        #[arg(default_value = "/sdcard/UniXNU/unixnu-logs.tar.gz")]
        dest: PathBuf,
    },
}
