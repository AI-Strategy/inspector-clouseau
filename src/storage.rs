//! Durable Append-Only WORM WAL Store (`storage`).
//!
//! Provides a crash-safe, append-only Write-Once-Read-Many (WORM) write-ahead log for
//! hash-chained [`ClouseauCaseFileReceipt`]s together with a monotonically advancing witness /
//! collector delivery watermark so Clouseau can immediately replay unacknowledged receipts
//! after `SIGKILL` or host reboot.

use std::{
    fs::{File, OpenOptions},
    io::{BufRead, BufReader, ErrorKind, Write},
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard},
};

use uuid::Uuid;

use crate::{ClouseauCaseFileReceipt, ClouseauError, verify_receipt_chain};

/// Durable append-only WORM ledger store with monotonic witness/collector delivery watermark
/// tracking for crash recovery and unacknowledged receipt replay.
pub trait WormLedgerStore: Send + Sync {
    /// Verifies receipt integrity (fail-closed) and durably appends `receipt` to the WORM store.
    fn append(&self, receipt: &ClouseauCaseFileReceipt) -> Result<(), ClouseauError>;

    /// Loads all stored receipts in append order.
    fn load_all(&self) -> Result<Vec<ClouseauCaseFileReceipt>, ClouseauError>;

    /// Loads all stored receipts and verifies the cryptographic hash chain from genesis.
    fn verify_stored_chain(&self) -> Result<bool, ClouseauError>;

    /// Monotonically advances the persisted delivery watermark to at least `sequence_no`.
    /// Never regresses below the previously acknowledged watermark.
    fn ack_up_to(&self, sequence_no: u64) -> Result<(), ClouseauError>;

    /// Returns the highest acknowledged delivery `sequence_no` (`0` if none acknowledged yet).
    fn acked_watermark(&self) -> Result<u64, ClouseauError>;

    /// Returns all stored receipts with `receipt.sequence_no > acked_watermark()` so callers can
    /// replay unacknowledged receipts to the witness or shared incident plane after a crash.
    fn pending_unacked(&self) -> Result<Vec<ClouseauCaseFileReceipt>, ClouseauError>;
}

/// Builds the default companion watermark path `<wal_path>.ack` without replacing any existing
/// extension on `wal_path`.
fn default_ack_path(wal_path: &Path) -> PathBuf {
    let mut os = wal_path.as_os_str().to_os_string();
    os.push(".ack");
    PathBuf::from(os)
}

fn ensure_parent_dir(path: &Path) -> Result<(), ClouseauError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|err| {
            ClouseauError::InvalidInput(format!(
                "failed to create parent directory for `{}`: {err}",
                path.display()
            ))
        })?;
    }
    Ok(())
}

/// Crash-safe append-only JSONL WORM WAL backed by `fsync` (`sync_all()`) and an atomic
/// temp-file-plus-rename delivery watermark file (`<wal_path>.ack` by default).
#[derive(Debug)]
pub struct JsonlFsyncWormStore {
    wal_path: PathBuf,
    ack_path: PathBuf,
    io_lock: Mutex<()>,
}

impl JsonlFsyncWormStore {
    /// Creates a new [`JsonlFsyncWormStore`] writing receipts to `wal_path` and persisting the
    /// delivery watermark to `<wal_path>.ack`.
    #[must_use]
    pub fn new(wal_path: impl Into<PathBuf>) -> Self {
        let wal_path = wal_path.into();
        let ack_path = default_ack_path(&wal_path);
        Self {
            wal_path,
            ack_path,
            io_lock: Mutex::new(()),
        }
    }

    /// Creates a new [`JsonlFsyncWormStore`] with an explicit companion watermark file path.
    #[must_use]
    pub fn with_ack_path(wal_path: impl Into<PathBuf>, ack_path: impl Into<PathBuf>) -> Self {
        Self {
            wal_path: wal_path.into(),
            ack_path: ack_path.into(),
            io_lock: Mutex::new(()),
        }
    }

    /// Returns the JSONL WAL file path.
    #[must_use]
    pub fn wal_path(&self) -> &Path {
        &self.wal_path
    }

    /// Returns the companion delivery watermark file path.
    #[must_use]
    pub fn ack_path(&self) -> &Path {
        &self.ack_path
    }

    fn lock_io(&self) -> Result<MutexGuard<'_, ()>, ClouseauError> {
        self.io_lock.lock().map_err(|_| {
            ClouseauError::InvalidInput("jsonl worm store io mutex poisoned".to_string())
        })
    }

    fn load_all_locked(&self) -> Result<Vec<ClouseauCaseFileReceipt>, ClouseauError> {
        let file = match File::open(&self.wal_path) {
            Ok(f) => f,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => {
                return Err(ClouseauError::InvalidInput(format!(
                    "failed to open WORM WAL `{}`: {err}",
                    self.wal_path.display()
                )));
            }
        };

        let reader = BufReader::new(file);
        let mut receipts = Vec::new();

        for (idx, line_res) in reader.lines().enumerate() {
            let line_no = idx.saturating_add(1);
            let line = line_res.map_err(|err| {
                ClouseauError::InvalidInput(format!(
                    "failed to read line {line_no} of WORM WAL `{}`: {err}",
                    self.wal_path.display()
                ))
            })?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let receipt: ClouseauCaseFileReceipt =
                serde_json::from_str(trimmed).map_err(|err| {
                    ClouseauError::InvalidInput(format!(
                        "corrupted or truncated WORM WAL entry at line {line_no} in `{}`: {err}",
                        self.wal_path.display()
                    ))
                })?;
            receipts.push(receipt);
        }

        Ok(receipts)
    }

    fn acked_watermark_locked(&self) -> Result<u64, ClouseauError> {
        let raw = match std::fs::read_to_string(&self.ack_path) {
            Ok(content) => content,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(0),
            Err(err) => {
                return Err(ClouseauError::InvalidInput(format!(
                    "failed to read ack watermark `{}`: {err}",
                    self.ack_path.display()
                )));
            }
        };

        raw.trim().parse::<u64>().map_err(|err| {
            ClouseauError::InvalidInput(format!(
                "corrupted ack watermark in `{}`: {err}",
                self.ack_path.display()
            ))
        })
    }

    fn write_watermark_atomic_locked(&self, sequence_no: u64) -> Result<(), ClouseauError> {
        ensure_parent_dir(&self.ack_path)?;

        let mut tmp_os = self.ack_path.as_os_str().to_os_string();
        tmp_os.push(format!(".tmp.{}", Uuid::new_v4()));
        let tmp_path = PathBuf::from(tmp_os);

        {
            let mut tmp_file = OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&tmp_path)
                .map_err(|err| {
                    ClouseauError::InvalidInput(format!(
                        "failed to create temp ack watermark `{}`: {err}",
                        tmp_path.display()
                    ))
                })?;

            let payload = format!("{sequence_no}\n");
            if let Err(err) = tmp_file.write_all(payload.as_bytes()) {
                drop(tmp_file);
                let _ = std::fs::remove_file(&tmp_path);
                return Err(ClouseauError::InvalidInput(format!(
                    "failed to write temp ack watermark `{}`: {err}",
                    tmp_path.display()
                )));
            }
            if let Err(err) = tmp_file.sync_all() {
                drop(tmp_file);
                let _ = std::fs::remove_file(&tmp_path);
                return Err(ClouseauError::InvalidInput(format!(
                    "failed to sync temp ack watermark `{}`: {err}",
                    tmp_path.display()
                )));
            }
        }

        if let Err(err) = std::fs::rename(&tmp_path, &self.ack_path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(ClouseauError::InvalidInput(format!(
                "failed to atomically replace ack watermark `{}`: {err}",
                self.ack_path.display()
            )));
        }

        Ok(())
    }
}

impl WormLedgerStore for JsonlFsyncWormStore {
    fn append(&self, receipt: &ClouseauCaseFileReceipt) -> Result<(), ClouseauError> {
        if !receipt.verify_integrity() {
            return Err(ClouseauError::InvalidInput(format!(
                "refusing to append receipt sequence_no={} with failed integrity verification",
                receipt.sequence_no
            )));
        }

        let mut line = serde_json::to_string(receipt).map_err(|err| {
            ClouseauError::InvalidInput(format!("failed to serialize receipt for WORM WAL: {err}"))
        })?;
        line.push('\n');

        let _guard = self.lock_io()?;
        ensure_parent_dir(&self.wal_path)?;

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.wal_path)
            .map_err(|err| {
                ClouseauError::InvalidInput(format!(
                    "failed to open WORM WAL `{}` for append: {err}",
                    self.wal_path.display()
                ))
            })?;

        file.write_all(line.as_bytes()).map_err(|err| {
            ClouseauError::InvalidInput(format!(
                "failed to append receipt to WORM WAL `{}`: {err}",
                self.wal_path.display()
            ))
        })?;
        file.sync_all().map_err(|err| {
            ClouseauError::InvalidInput(format!(
                "failed to fsync WORM WAL `{}`: {err}",
                self.wal_path.display()
            ))
        })?;

        Ok(())
    }

    fn load_all(&self) -> Result<Vec<ClouseauCaseFileReceipt>, ClouseauError> {
        let _guard = self.lock_io()?;
        self.load_all_locked()
    }

    fn verify_stored_chain(&self) -> Result<bool, ClouseauError> {
        let _guard = self.lock_io()?;
        let entries = self.load_all_locked()?;
        Ok(verify_receipt_chain(&entries))
    }

    fn ack_up_to(&self, sequence_no: u64) -> Result<(), ClouseauError> {
        let _guard = self.lock_io()?;
        let current = self.acked_watermark_locked()?;
        if sequence_no <= current {
            return Ok(());
        }
        self.write_watermark_atomic_locked(sequence_no)
    }

    fn acked_watermark(&self) -> Result<u64, ClouseauError> {
        let _guard = self.lock_io()?;
        self.acked_watermark_locked()
    }

    fn pending_unacked(&self) -> Result<Vec<ClouseauCaseFileReceipt>, ClouseauError> {
        let _guard = self.lock_io()?;
        let watermark = self.acked_watermark_locked()?;
        let entries = self.load_all_locked()?;
        Ok(entries
            .into_iter()
            .filter(|receipt| receipt.sequence_no > watermark)
            .collect())
    }
}

#[derive(Debug, Default)]
struct InMemoryWormState {
    entries: Vec<ClouseauCaseFileReceipt>,
    acked_watermark: u64,
}

/// Pure in-memory `Mutex`-backed [`WormLedgerStore`] for embedded, WASM, and unit-test usage.
#[derive(Debug, Default)]
pub struct InMemoryWormStore {
    state: Mutex<InMemoryWormState>,
}

impl InMemoryWormStore {
    /// Creates an empty [`InMemoryWormStore`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn lock_state(&self) -> Result<MutexGuard<'_, InMemoryWormState>, ClouseauError> {
        self.state.lock().map_err(|_| {
            ClouseauError::InvalidInput("in-memory worm store mutex poisoned".to_string())
        })
    }
}

impl WormLedgerStore for InMemoryWormStore {
    fn append(&self, receipt: &ClouseauCaseFileReceipt) -> Result<(), ClouseauError> {
        if !receipt.verify_integrity() {
            return Err(ClouseauError::InvalidInput(format!(
                "refusing to append receipt sequence_no={} with failed integrity verification",
                receipt.sequence_no
            )));
        }

        let mut guard = self.lock_state()?;
        guard.entries.push(receipt.clone());
        Ok(())
    }

    fn load_all(&self) -> Result<Vec<ClouseauCaseFileReceipt>, ClouseauError> {
        let guard = self.lock_state()?;
        Ok(guard.entries.clone())
    }

    fn verify_stored_chain(&self) -> Result<bool, ClouseauError> {
        let guard = self.lock_state()?;
        Ok(verify_receipt_chain(&guard.entries))
    }

    fn ack_up_to(&self, sequence_no: u64) -> Result<(), ClouseauError> {
        let mut guard = self.lock_state()?;
        if sequence_no > guard.acked_watermark {
            guard.acked_watermark = sequence_no;
        }
        Ok(())
    }

    fn acked_watermark(&self) -> Result<u64, ClouseauError> {
        let guard = self.lock_state()?;
        Ok(guard.acked_watermark)
    }

    fn pending_unacked(&self) -> Result<Vec<ClouseauCaseFileReceipt>, ClouseauError> {
        let guard = self.lock_state()?;
        let watermark = guard.acked_watermark;
        Ok(guard
            .entries
            .iter()
            .filter(|receipt| receipt.sequence_no > watermark)
            .cloned()
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use chrono::Utc;

    use super::*;
    use crate::{ClouseauSpotCheckCandidate, InspectorClouseauEngine};

    const TEST_SECRET: &[u8] = b"storage-worm-wal-unit-test-secret-key-2026";

    struct TempWalFiles {
        wal_path: PathBuf,
        ack_path: PathBuf,
    }

    impl TempWalFiles {
        fn new(label: &str) -> Self {
            let wal_path =
                std::env::temp_dir().join(format!("clouseau-wal-{label}-{}.jsonl", Uuid::new_v4()));
            let ack_path = default_ack_path(&wal_path);
            Self { wal_path, ack_path }
        }
    }

    impl Drop for TempWalFiles {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.wal_path);
            let _ = std::fs::remove_file(&self.ack_path);
        }
    }

    fn generate_chain(count: usize) -> Result<Vec<ClouseauCaseFileReceipt>, ClouseauError> {
        let mut engine = InspectorClouseauEngine::from_master_secret(TEST_SECRET)?;
        let now = Utc::now();
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let cand = ClouseauSpotCheckCandidate::minimal(format!("target-{i}"), "acme-prod");
            let epoch_ms = 1_762_876_800_000u64.saturating_add((i as u64).saturating_mul(1_000));
            let receipt = engine.stumble_and_inspect(&[cand], epoch_ms, now, Uuid::new_v4())?;
            out.push(receipt);
        }
        Ok(out)
    }

    #[test]
    fn jsonl_store_empty_before_first_append() -> Result<(), ClouseauError> {
        let tmp = TempWalFiles::new("empty");
        let store = JsonlFsyncWormStore::new(&tmp.wal_path);

        assert_eq!(store.wal_path(), tmp.wal_path.as_path());
        assert_eq!(store.ack_path(), tmp.ack_path.as_path());
        assert!(store.load_all()?.is_empty());
        assert!(store.verify_stored_chain()?);
        assert_eq!(store.acked_watermark()?, 0);
        assert!(store.pending_unacked()?.is_empty());
        Ok(())
    }

    #[test]
    fn jsonl_store_append_and_reload_after_drop() -> Result<(), ClouseauError> {
        let tmp = TempWalFiles::new("reload");
        let receipts = generate_chain(3)?;

        {
            let store = JsonlFsyncWormStore::new(&tmp.wal_path);
            for receipt in &receipts {
                store.append(receipt)?;
            }
        }

        let reopened = JsonlFsyncWormStore::new(&tmp.wal_path);
        let loaded = reopened.load_all()?;
        assert_eq!(loaded, receipts);
        assert!(reopened.verify_stored_chain()?);
        Ok(())
    }

    #[test]
    fn jsonl_store_detects_on_disk_tampering() -> Result<(), ClouseauError> {
        let tmp = TempWalFiles::new("tamper");
        let receipts = generate_chain(3)?;

        let store = JsonlFsyncWormStore::new(&tmp.wal_path);
        for receipt in &receipts {
            store.append(receipt)?;
        }
        assert!(store.verify_stored_chain()?);
        drop(store);

        let raw = std::fs::read_to_string(&tmp.wal_path)
            .map_err(|err| ClouseauError::InvalidInput(err.to_string()))?;
        let tampered = raw.replacen("target-1", "target-9", 1);
        assert_ne!(raw, tampered);
        std::fs::write(&tmp.wal_path, tampered)
            .map_err(|err| ClouseauError::InvalidInput(err.to_string()))?;

        let reopened = JsonlFsyncWormStore::new(&tmp.wal_path);
        assert!(!reopened.verify_stored_chain()?);
        Ok(())
    }

    #[test]
    fn jsonl_store_rejects_corrupted_truncated_line() -> Result<(), ClouseauError> {
        let tmp = TempWalFiles::new("corrupt");
        let receipts = generate_chain(2)?;

        let store = JsonlFsyncWormStore::new(&tmp.wal_path);
        for receipt in &receipts {
            store.append(receipt)?;
        }

        let mut file = OpenOptions::new()
            .append(true)
            .open(&tmp.wal_path)
            .map_err(|err| ClouseauError::InvalidInput(err.to_string()))?;
        file.write_all(b"{\"schema_version\":\"2.0\",\"truncated\":")
            .map_err(|err| ClouseauError::InvalidInput(err.to_string()))?;
        file.sync_all()
            .map_err(|err| ClouseauError::InvalidInput(err.to_string()))?;
        drop(file);

        let err = store.load_all();
        assert!(matches!(err, Err(ClouseauError::InvalidInput(_))));
        Ok(())
    }

    #[test]
    fn jsonl_store_monotonic_ack_persistence_and_pending_replay() -> Result<(), ClouseauError> {
        let tmp = TempWalFiles::new("watermark");
        let receipts = generate_chain(4)?;

        {
            let store = JsonlFsyncWormStore::new(&tmp.wal_path);
            for receipt in &receipts {
                store.append(receipt)?;
            }
            assert_eq!(store.pending_unacked()?.len(), 4);

            store.ack_up_to(2)?;
            assert_eq!(store.acked_watermark()?, 2);

            // Monotonicity: lower sequence numbers must never regress the watermark.
            store.ack_up_to(1)?;
            assert_eq!(store.acked_watermark()?, 2);
            store.ack_up_to(0)?;
            assert_eq!(store.acked_watermark()?, 2);
        }

        // Reload after simulated crash/restart.
        let reopened = JsonlFsyncWormStore::new(&tmp.wal_path);
        assert_eq!(reopened.acked_watermark()?, 2);

        let pending = reopened.pending_unacked()?;
        assert_eq!(pending.len(), 2);
        assert_eq!(pending[0].sequence_no, 3);
        assert_eq!(pending[1].sequence_no, 4);

        reopened.ack_up_to(4)?;
        assert_eq!(reopened.acked_watermark()?, 4);
        assert!(reopened.pending_unacked()?.is_empty());
        Ok(())
    }

    #[test]
    fn jsonl_store_fail_closed_rejects_tampered_receipt_on_append() -> Result<(), ClouseauError> {
        let tmp = TempWalFiles::new("fail-closed");
        let mut receipts = generate_chain(1)?;
        let Some(mut tampered) = receipts.pop() else {
            return Err(ClouseauError::InvalidInput(
                "expected generated receipt".to_string(),
            ));
        };
        tampered.target_id = "forged-target".to_string();

        let store = JsonlFsyncWormStore::new(&tmp.wal_path);
        let result = store.append(&tampered);
        assert!(matches!(result, Err(ClouseauError::InvalidInput(_))));
        assert!(store.load_all()?.is_empty());
        Ok(())
    }

    #[test]
    fn jsonl_store_concurrent_appends_do_not_interleave() -> Result<(), ClouseauError> {
        let tmp = TempWalFiles::new("concurrent");
        let receipts = generate_chain(4)?;
        let store = Arc::new(JsonlFsyncWormStore::new(&tmp.wal_path));

        let mut handles = Vec::with_capacity(receipts.len());
        for receipt in receipts {
            let store_clone = Arc::clone(&store);
            handles.push(std::thread::spawn(move || store_clone.append(&receipt)));
        }

        for handle in handles {
            let join_res = handle.join().map_err(|_| {
                ClouseauError::InvalidInput("concurrent append worker thread panicked".to_string())
            })?;
            join_res?;
        }

        let loaded = store.load_all()?;
        assert_eq!(loaded.len(), 4);
        for receipt in &loaded {
            assert!(receipt.verify_integrity());
        }
        Ok(())
    }

    #[test]
    fn in_memory_store_lifecycle_monotonic_ack_and_fail_closed() -> Result<(), ClouseauError> {
        let receipts = generate_chain(3)?;
        let store = InMemoryWormStore::new();

        assert!(store.load_all()?.is_empty());
        assert!(store.verify_stored_chain()?);
        assert_eq!(store.acked_watermark()?, 0);

        for receipt in &receipts {
            store.append(receipt)?;
        }

        assert_eq!(store.load_all()?, receipts);
        assert!(store.verify_stored_chain()?);
        assert_eq!(store.pending_unacked()?.len(), 3);

        store.ack_up_to(2)?;
        assert_eq!(store.acked_watermark()?, 2);
        store.ack_up_to(1)?;
        assert_eq!(store.acked_watermark()?, 2);

        let pending = store.pending_unacked()?;
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].sequence_no, 3);

        let mut tampered = receipts[0].clone();
        tampered.tenant_id = "evil-tenant".to_string();
        let err = store.append(&tampered);
        assert!(matches!(err, Err(ClouseauError::InvalidInput(_))));
        assert_eq!(store.load_all()?.len(), 3);
        Ok(())
    }
}
