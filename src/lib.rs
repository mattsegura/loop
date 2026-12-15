// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Shared pure-Rust Loop Core library backing the unified `loop` binary (CLI and daemon).

pub mod audit;
pub mod client;
pub mod daemon;
pub mod discover;
pub mod discovery_search;
pub mod envelope;
pub mod exec;
pub mod identity;
pub mod network;
pub mod probe;
pub mod protocol;
pub mod proxy;
pub mod pty;
pub mod router;
pub mod rpc;
pub mod state;
pub mod store;
pub mod sys;
pub mod transport;
pub mod vault;
pub mod whitelist;
pub mod wrap;
