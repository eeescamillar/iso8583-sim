//! Capa de infraestructura: catálogo financiero sobre SQLite.
//!
//! Esta capa es independiente del switch. Los repositorios son la única ruta al
//! SQL; `authorization.rs`, `validation.rs`, `mac_keys.rs` y `server/` no
//! contienen SQL directo ni dependen de este módulo.
pub mod database;
