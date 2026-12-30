//! Capa de infraestructura: catálogo financiero sobre SQLite.
//!
//! Esta capa es independiente del switch. Los repositorios son la única ruta al
//! SQL; `authorization.rs`, `validation.rs`, `mac_keys.rs` y `server/` no
//! contienen SQL directo ni dependen de este módulo.
pub mod connection;
pub mod group_commit;
pub mod migrations;
pub mod purchase;
pub mod purchase_ledger;
pub mod repositories;
pub mod seed;

pub use connection::{Database, DatabaseError};
pub use group_commit::GroupCommitLedger;
pub use purchase::{
    DeclineReason, PurchaseOutcome, PurchaseRequest, RESERVATION_TTL_SECS, authorize_purchase,
};

#[cfg(test)]
mod tests;
