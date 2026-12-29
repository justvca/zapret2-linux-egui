//! Core services used by the GUI.
//!
//! The module intentionally keeps all privileged/system work in plain,
//! synchronous functions so that the UI can call them from small async tasks.

pub mod assets;
pub mod diagnostics;
pub mod dpi;
pub mod elevate;
pub mod iptables;
pub mod nftables;
pub mod paths;
pub mod privileged;
pub mod service;
pub mod settings;
pub mod strategies;
pub mod targets;
pub mod tester;
pub mod updater;

pub use paths::AppPaths;
