// SPDX-License-Identifier: MIT
/*
 * TEAL Daemon (teald)
 *
 * Copyright (c) 2026 Toshiyuki Igarashi
 */
use super::lifecycle::EvidenceStorage;
use super::schema::AuditLogEntry;
use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::PathBuf;
use std::sync::Mutex;

const LOG_PATH: &str = "/var/log/teal/audit.jsonl";

/// Owned by one Evidence runtime. The mutex serializes write/sync/rotation,
/// and no guard is held across async work. Preserve lazy file opening.
pub(crate) struct FileStorage {
    path: PathBuf,
    writer: Mutex<Option<BufWriter<File>>>,
}

impl Default for FileStorage {
    fn default() -> Self {
        Self::new(LOG_PATH)
    }
}

impl FileStorage {
    pub(crate) fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into(), writer: Mutex::new(None) }
    }

    fn open(&self) -> io::Result<BufWriter<File>> {
        Ok(BufWriter::new(OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?))
    }

    fn with_writer<T>(&self, f: impl FnOnce(&mut BufWriter<File>) -> io::Result<T>) -> io::Result<T> {
        let mut guard = self.writer.lock()
            .map_err(|_| io::Error::other("Audit log lock poisoned"))?;
        if guard.is_none() {
            *guard = Some(self.open()?);
        }
        f(guard.as_mut().expect("writer initialized"))
    }

    fn sync_writer(writer: &mut BufWriter<File>) -> io::Result<()> {
        writer.flush()?;
        writer.get_ref().sync_all()
    }
}

impl EvidenceStorage for FileStorage {
    fn write(&self, entry: &AuditLogEntry) -> io::Result<()> {
        // Serialize a complete JSONL record before locking the file.
        let mut record = serde_json::to_vec(entry)
            .map_err(|e| io::Error::other(format!("JSON serialisation error: {e}")))?;
        record.push(b'\n');
        self.with_writer(|writer| writer.write_all(&record))
    }

    fn sync(&self) -> io::Result<()> {
        self.with_writer(Self::sync_writer)
    }

    fn rotate(&self) -> io::Result<()> {
        self.with_writer(|writer| {
            // The old file must be synced before we release it. Failure of
            // either sync or open leaves the old writer installed.
            Self::sync_writer(writer)?;
            let new_writer = self.open()?;
            *writer = new_writer;
            Ok(())
        })
    }
}
