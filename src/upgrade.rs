//! Preserve the original inputs to an irreversible legacy ledger conversion.
//! Called under daemon.lock, before even the state loader can change the files.
use crate::identity::atomic_write_private;
use anyhow::{ensure, Context, Result};
use std::{fs, path::Path};

pub(crate) fn preserve_legacy(root: &Path) -> Result<()> {
    let ledger = root.join("operations.json");
    let state = root.join("state.json");
    if !state.try_exists()? && !ledger.try_exists()? {
        return Ok(());
    }
    if ledger.try_exists()? && fs::read(&ledger)? == crate::operations::FORMAT {
        ensure!(
            state.is_file() && root.join("operations.d").is_dir(),
            "Incomplete Loop identity. Restore the complete directory before starting."
        );
        return Ok(());
    }
    let backup = root.join("pre-4.2");
    let inputs = ["state.json", "operations.json", "provider_receipts.json"];
    if backup.try_exists()? {
        // A crash can leave the state converted before the marker is published.
        ensure!(
            backup.join("complete").is_file(),
            "Incomplete pre-4.2 backup. Preserve this directory and inspect before retrying."
        );
        return Ok(());
    }
    let staging = root.join(format!(".pre-4.2-{}", crate::operations::new_id()?));
    crate::sys::ensure_private_dir(&staging)?;
    for name in inputs {
        let src = root.join(name);
        if src.try_exists()? {
            ensure!(
                src.symlink_metadata()?.is_file(),
                "Expected regular migration input {name}"
            );
            atomic_write_private(&staging.join(name), &fs::read(src)?)?;
        }
    }
    atomic_write_private(
        &staging.join("complete"),
        b"Migration inputs only. Do not roll back a live identity.\n",
    )?;
    fs::rename(&staging, &backup).context("Cannot preserve pre-4.2 migration inputs")?;
    fs::File::open(root)?.sync_all()?;
    Ok(())
}
