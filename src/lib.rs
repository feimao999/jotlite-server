//! JotLite sync server library exports (shared by binary CLI and integration tests).

pub mod api;
pub mod config;
pub mod db;
pub mod oidc;
pub mod shares;
pub mod web;

pub use api::{build_router, AppState};
pub use config::{Config, OidcConfig};
pub use db::ServerStore;
