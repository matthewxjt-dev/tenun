//! Library behind the `tenun` CLI and the `tenun mcp` server.
//!
//! * [`store`]: a working directory with a `.tenun/` replica (key + change log).
//! * [`config`]: `.tenun/config` (identity label/kind, hub remotes).
//! * [`remote`]: blocking HTTP client for a Tenun hub (reconcile, push, pull, register).
//! * [`ops`]: high-level operations shared by the CLI and the MCP server.
//! * [`order`]: minimal ordering ops, so independent inserts never conflict.
//! * [`affected`]: definitions (and tests) affected by a set of changes.
//! * [`labels`]: display names for keys (grants, own identity, hub).
//! * [`perms`]: roots, grants, revocations and authority.
//! * [`trust`]: agent trust on plain Git (signed commits, refs/tenun/trust, hooks, verify).
//! * [`mcp`]: a stdio Model Context Protocol server exposing the above as tools.

pub mod affected;
pub mod config;
pub mod ignore;
pub mod labels;
pub mod mcp;
pub mod ops;
pub mod order;
pub mod perms;
pub mod queue;
pub mod remote;
pub mod safefs;
pub mod secrets;
pub mod space;
pub mod store;
pub mod trust;

use std::fmt;

/// Error with a human- and agent-readable message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(pub String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

impl From<String> for Error {
    fn from(s: String) -> Self {
        Error(s)
    }
}

impl From<&str> for Error {
    fn from(s: &str) -> Self {
        Error(s.to_string())
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error(e.to_string())
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// Shorthand for `Err(Error(format!(...)))`.
#[macro_export]
macro_rules! bail {
    ($($t:tt)*) => { return Err($crate::Error(format!($($t)*))) };
}
