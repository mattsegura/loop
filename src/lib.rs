// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Shared pure-Rust Loop Core library backing the unified `loop` binary (CLI, daemon, dashboard, and built-in MCP server).

mod upgrade;
pub const VERSION: &str = env!("LOOP_BUILD_VERSION");
pub mod binding;
pub mod capability;
pub mod client;
pub mod contract;
pub mod daemon;
pub mod exec;
pub mod extensions;
pub mod home;
pub mod hooks;
pub mod identity;
pub mod management;
pub mod network;
pub mod operations;
pub mod outbox;
pub mod owner;
pub mod protocol;
pub mod provider;
pub mod requests;
pub mod router;
pub mod rpc;
pub mod state;
pub mod store;
pub mod sys;
pub mod task;
pub mod task_runner;
pub mod transport;
pub mod whitelist;
