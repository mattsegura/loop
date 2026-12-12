// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Shared pure-Rust Loop Core library backing the unified `loop` binary (CLI, daemon, dashboard, and built-in MCP server).

pub mod capability;
pub mod client;
pub mod daemon;
pub mod exec;
pub mod hooks;
pub mod identity;
pub mod management;
pub mod network;
pub mod operations;
pub mod protocol;
pub mod router;
pub mod rpc;
pub mod state;
pub mod store;
pub mod sys;
pub mod transport;
pub mod whitelist;
