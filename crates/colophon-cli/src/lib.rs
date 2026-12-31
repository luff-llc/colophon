//! `colophon`: an agent member of a Colophon 0.5 account, over its home
//! (docs/agent-access.md §4–§6).
//!
//! The library is the whole program; `main.rs` only wires it to the process. Every command is a
//! function of an [`host::Env`] (the members' root, the transport, the clock), so tests run the
//! same code against an in-process home.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod args;
mod behind;
mod changes;
mod agent;
mod combine;
mod conflicts;
mod copy;
pub mod commands;
mod cosign;
pub mod dir;
pub mod error;
mod follow;
pub mod host;
mod import;
pub mod join;
pub mod law;
mod lookup;
mod requests;
pub mod mcp;
pub mod migrate;
pub mod module;
mod now;
pub mod outside;
pub mod owner;
mod owners;
mod purchases;
pub mod relay;
pub mod saved;
pub mod second_key;
pub mod sessions;
pub mod state;
pub mod through;
mod tiers;
pub mod touch;
pub mod transport;
mod upgrade;
mod watch;
pub mod words;

/// Data modules shipped with the Colophon CLI.
pub fn modules() -> colophon_core::domain::ModuleRegistry {
    colophon_core::domain::ModuleRegistry::default()
        .with(&colophon_saved::ReadingSaved)
        .with(&colophon_listening::ListeningPodcasts)
        .with(&colophon_notes::Notes)
        .with(&colophon_books::ReadingBooks)
}

pub use follow::stop as stop_following;

/// Whether a tool exists, regardless of what a member may call: a domain's, or one this host answers.
pub(crate) fn has_tool(tool: &str) -> bool {
    tool == colophon_saved::host::TEXT_TOOL || colophon_core::v05::account::Account::has_tool(&modules(), tool)
}
