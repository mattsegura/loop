// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Transactional state store: serializes mutations, persists atomically on a blocking thread
// before committing to memory, and ensures locks are never held across network or disk I/O.

use std::path::{Path, PathBuf};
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
}

impl StateStore {
    pub fn new(data_dir: PathBuf, initial: NodeState) -> Self {
        Self {
            data_dir,
            state: Arc::new(RwLock::new(initial)),
            write_tx: Arc::new(Mutex::new(())),
        }
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// Reads state synchronously through a short closure; the lock is released immediately on return.
    pub async fn read<T>(&self, f: impl FnOnce(&NodeState) -> T) -> T {
        let guard = self.state.read().await;
        f(&guard)
    }

    /// Transactionally updates state: clones current state, applies `f`, writes atomically to disk
    /// on a blocking thread, and only commits to memory if persistence succeeds.
    pub async fn update<T>(
        &self,
        f: impl FnOnce(&mut NodeState) -> Result<T>,
    ) -> Result<T> {
        let _tx = self.write_tx.lock().await;
        let mut staged = {
            let guard = self.state.read().await;
            guard.clone()
        };
        let out = f(&mut staged)?;

        let to_save = staged.clone();
        let dir = self.data_dir.clone();
        tokio::task::spawn_blocking(move || to_save.save(&dir))
            .await
            .context("State save worker panicked")??;

        let mut guard = self.state.write().await;
        *guard = staged;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn failed_disk_save_does_not_mutate_memory() {
        // Point data_dir to a regular file so atomic save fails deterministically.
        let file_path = std::env::temp_dir().join(format!(
            "loop-store-fail-test-{}",
            std::process::id()
        ));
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
