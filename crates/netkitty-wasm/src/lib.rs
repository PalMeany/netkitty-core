//! The wasm-bindgen surface for the web client: crypto, model and the sync engine.
//!
//! [`NetKittyClient`] is the normal entry point. It holds keys in memory for the session,
//! and calling `lock` or dropping the page discards them. Lower-level functions are there
//! for tests and tooling. Values cross as JSON-compatible JS objects, and failures throw
//! a JS `Error` with a stable `code` property.

#![cfg(target_arch = "wasm32")]
#![allow(missing_debug_implementations)]

mod client;
mod error;
mod primitives;
mod transport;

pub use client::NetKittyClient;
pub use primitives::*;
#[doc(hidden)]
pub use transport::BrowserLive;
