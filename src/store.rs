// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Transactional state store: serializes mutations, persists atomically on a blocking thread
// before publishing to memory. Readers remain available during disk I/O.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use anyhow::{Context, Result};
use tokio::sync::{Mutex, RwLock};

use crate::state::NodeState;

/// Once the save is submitted, the worker owns the writer lock through
/// publication. Cancelling the caller cannot expose a stale snapshot to the
/// next writer, even if it happens while the file is being replaced.
pub(crate) async fn update_snapshot<S: Clone + Send + Sync + 'static, T>(
    write_tx: &Arc<Mutex<()>>,
    current: &Arc<RwLock<S>>,
    epoch: Option<Arc<AtomicU64>>,
    update: impl FnOnce(&mut S) -> Result<(bool, T)>,
    save: impl FnOnce(&S) -> Result<()> + Send + 'static,
) -> Result<T> {
    let tx = write_tx.clone().lock_owned().await;
    let mut staged = current.read().await.clone();
    let (changed, out) = update(&mut staged)?;
    if changed {
        let current = current.clone();
        tokio::task::spawn_blocking(move || -> Result<()> {
            let _tx = tx;
            save(&staged)?;
            let mut guard = current.blocking_write();
            *guard = staged;
            if let Some(epoch) = epoch {
                epoch.fetch_add(1, Ordering::Release);
            }
            Ok(())
        })
        .await
        .context("Snapshot save worker panicked")??;
    }
    Ok(out)
}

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
        let dir = self.data_dir.clone();
        update_snapshot(
            &self.write_tx,
            &self.state,
            Some(self.epoch.clone()),
            |st| {
                let result = f(st)?;
                if result.0 {
                    crate::requests::maintain(st, false);
                    crate::outbox::maintain(st);
                }
                Ok(result)
            },
            move |st| st.save(&dir),
        )
        .await
    }

    /// Persists runtime-only counters (such as remaining finite-grant uses) atomically
    /// without bumping the policy `epoch`, so concurrent executions do not invalidate
    /// unrelated owner reviews or approvals.
    pub async fn update_runtime_if<T>(
        &self,
        f: impl FnOnce(&mut NodeState) -> Result<(bool, T)>,
    ) -> Result<T> {
        let dir = self.data_dir.clone();
        update_snapshot(&self.write_tx, &self.state, None, f, move |st| {
            st.save(&dir)
        })
        .await
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) async fn wait_for_save(path: &Path) {
        use std::time::Duration;
        tokio::time::timeout(Duration::from_secs(5), async {
            while !path.exists() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("snapshot was never persisted");
    }

    #[tokio::test]
    async fn cancelled_writer_still_publishes_state() {
        let dir = std::env::temp_dir().join(crate::operations::new_id().unwrap());
        std::fs::create_dir(&dir).unwrap();
        let store = StateStore::new(dir.clone(), NodeState::new(Some("original".into())));
        // A reader delays publication until after we cancel the caller.
        let reader = store.state.read().await;
        let writer = store.clone();
        let task = tokio::spawn(async move {
            writer
                .update(|st| {
                    st.name = "first".into();
                    Ok(())
                })
                .await
        });
        wait_for_save(&NodeState::state_path(&dir)).await;
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        let next = store.clone();
        let second = tokio::spawn(async move {
            next.update(|st| {
                st.name.push_str("-second");
                Ok(())
            })
            .await
        });
        tokio::task::yield_now().await;
        drop(reader);
        second.await.unwrap().unwrap();
        let disk = NodeState::load_or_create(&dir, None).unwrap();
        std::fs::remove_dir_all(dir).unwrap();
        assert_eq!(disk.name, "first-second");
        assert_eq!(store.read(|st| st.name.clone()).await, disk.name);
        assert_eq!(store.epoch(), 2);
    }

    #[tokio::test]
    async fn unchanged_state_skips_publication() {
        let store = StateStore::new(
            std::env::temp_dir().join(crate::operations::new_id().unwrap()),
            NodeState::new(Some("original".into())),
        );
        store
            .update_if(|st| {
                st.name = "unused".into();
                Ok((false, ()))
            })
            .await
            .unwrap();
        assert_eq!(store.read(|st| st.name.clone()).await, "original");
        assert_eq!(store.epoch(), 0);
        assert!(!store.data_dir().exists());
    }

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
