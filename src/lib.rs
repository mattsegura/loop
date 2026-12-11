// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Shared pure-Rust Loop Core library used by the `loop` CLI/daemon and thin adapters (`loop-mcp`).

pub mod client;
pub mod daemon;
pub mod exec;
pub mod hooks;
pub mod identity;
pub mod protocol;
pub mod router;
pub mod rpc;
pub mod state;
pub mod store;
pub mod sys;
pub mod transport;
pub mod whitelist;
