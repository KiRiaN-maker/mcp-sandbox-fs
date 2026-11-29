//! # mcp-pulse
//!
//! A security and observability proxy for [Model Context Protocol] servers.
//!
//! [Model Context Protocol]: https://modelcontextprotocol.io

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod audit;
pub mod config;
pub mod framing;
pub mod glob;
pub mod jsonrpc;
pub mod metrics;
pub mod policy;
pub mod redact;
pub mod stats;
pub mod timefmt;

use std::sync::{Mutex, MutexGuard, PoisonError};

/// Locks a mutex, recovering the data if a thread panicked while holding it.
/// The protected values (counters, maps of pending requests) stay usable
/// after a panic, and the proxy should keep relaying rather than abort.
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
