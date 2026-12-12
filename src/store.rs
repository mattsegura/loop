// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Transactional state store: serializes mutations, persists atomically on a blocking thread
// before committing to memory, and ensures locks are never held across network or disk I/O.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use anyhow::{Context, Result};
use tokio::sync::{Mutex, RwLock};

use crate::state::NodeState;

#[derive(Clone)]
pub struct StateStore {
    data_dir: PathBuf,
    state: Arc<RwLock<NodeState>>,
    /// Serializes read-modify-persist-commit transactions without blocking readers during disk I/O.
    write_tx: Arc<Mutex<()>>,
    /// Monotonic counter incremented after each persisted state commit.
    epoch: Arc<AtomicU64>,
}

impl StateStore {
    pub fn new(data_dir: PathBuf, initial: NodeState) -> Self {
        Self {
            data_dir,
            state: Arc::new(RwLock::new(initial)),
            write_tx: Arc::new(Mutex::new(())),
            epoch: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    /// Reads state synchronously through a short closure; the lock is released immediately on return.
    pub async fn read<T>(&self, f: impl FnOnce(&NodeState) -> T) -> T {
        let guard = self.state.read().await;
        f(&guard)
    }

    /// Transactionally updates state: clones current state, applies `f`, writes atomically to disk
    /// on a blocking thread, and only commits to memory if persistence succeeds.
    pub async fn update<T>(&self, f: impl FnOnce(&mut NodeState) -> Result<T>) -> Result<T> {
        self.update_if(|st| f(st).map(|out| (true, out))).await
    }

    /// Transactionally updates state only when `f` reports `changed == true`: clones current state,
    /// applies `f`, and returns immediately without disk I/O or bumping `epoch` if unchanged.
    /// When changed, writes atomically to disk on a blocking thread and only commits to memory
    /// and bumps `epoch` if persistence succeeds.
    pub async fn update_if<T>(
        &self,
        f: impl FnOnce(&mut NodeState) -> Result<(bool, T)>,
    ) -> Result<T> {
        let _tx = self.write_tx.lock().await;
        let mut staged = {
            let guard = self.state.read().await;
            guard.clone()
        };
        let (changed, out) = f(&mut staged)?;
        if !changed {
            return Ok(out);
        }

        let dir = self.data_dir.clone();
        // Return the persisted snapshot instead of cloning all peers and receipts twice.
        let staged = tokio::task::spawn_blocking(move || -> Result<NodeState> {
            staged.save(&dir)?;
            Ok(staged)
        })
        .await
        .context("State save worker panicked")??;

        let mut guard = self.state.write().await;
        *guard = staged;
        self.epoch.fetch_add(1, Ordering::Release);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn failed_disk_save_does_not_mutate_memory() {
        // Point data_dir to a regular file so atomic save fails deterministically.
        let file_path =
            std::env::temp_dir().join(format!("loop-store-fail-test-{}", std::process::id()));
        std::fs::write(&file_path, b"not-a-dir").unwrap();

        let store = StateStore::new(file_path.clone(), NodeState::new(Some("original".into())));
        let res = store
            .update(|st| {
                st.name = "mutated".into();
                Ok(())
            })
            .await;
        assert!(res.is_err());
        assert_eq!(store.read(|st| st.name.clone()).await, "original");

        let _ = std::fs::remove_file(&file_path);
    }
}
